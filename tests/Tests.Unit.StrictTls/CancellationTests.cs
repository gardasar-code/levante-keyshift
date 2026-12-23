using System.Diagnostics;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>Cancellation and the deadline end the operation and close its socket at every stage.</summary>
public sealed class CancellationTests
{
    /// <summary>Much longer than any test, so only a cancellation can end an operation in time.</summary>
    private static readonly TimeSpan Never = TimeSpan.FromMinutes(5);

    /// <summary>Less than the 5 seconds during which .NET keeps an attempt to connect after its request is canceled.</summary>
    private static readonly TimeSpan AtOnce = TimeSpan.FromSeconds(3);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static TheoryData<string, bool> Stages
    {
        get
        {
            var data = new TheoryData<string, bool>();
            foreach (var stage in new[] { "headers", "body", "record" })
            {
                data.Add(stage, false);
                data.Add(stage, true);
            }

            return data;
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Close_Socket_When_Operation_Ends_After_ClientHello(bool isTimeout)
    {
        await using var server = RawServer.Start();
        await using var fixture = await StrictStand.StartFixtureAsync(
            new Uri($"https://127.0.0.1:{server.Port}"), Ct, configure: x => SetTimeout(x, isTimeout));

        await AssertEndedAsync(fixture.Provider, isTimeout, () => server.Received.Length > 0);

        await StrictStand.WaitAsync(() => server.ClosedByClient == server.Connections, Ct, AtOnce);
        StrictTlsTests.AssertOnlyHandshake(server);
    }

    [Theory]
    [MemberData(nameof(Stages))]
    public async Task Should_Close_Socket_When_Operation_Ends_During_Response(string stage, bool isTimeout)
    {
        await using var stand = await StrictStand.StartAsync(Ct, x => SetTimeout(x, isTimeout));
        Stall(stand, stage);

        await AssertEndedAsync(stand.Provider, isTimeout, () => !stand.Transit.Requests.IsEmpty);

        await StrictStand.WaitAsync(() => stand.Tls.OpenConnections == 0, Ct);
    }

    [Fact]
    public async Task Should_Not_Accumulate_Sockets_When_Many_Operations_Are_Canceled()
    {
        await using var server = RawServer.Start();
        await using var silent = await StrictStand.StartFixtureAsync(
            new Uri($"https://127.0.0.1:{server.Port}"), Ct, configure: static x => SetTimeout(x, isTimeout: false));
        await using var stand = await StrictStand.StartAsync(Ct, static x => SetTimeout(x, isTimeout: false));
        Stall(stand, "body");

        for (var i = 1; i <= 20; i++)
        {
            await AssertEndedAsync(silent.Provider, isTimeout: false, () => server.Connections >= i);
            await AssertEndedAsync(stand.Provider, isTimeout: false, () => stand.Transit.Requests.Count >= i);
        }

        await StrictStand.WaitAsync(() => server.ClosedByClient == server.Connections, Ct, AtOnce);
        await StrictStand.WaitAsync(() => stand.Tls.OpenConnections == 0, Ct);
        stand.Transit.Override = null;
        await stand.WrapAsync(Ct);
        Assert.Equal(1, stand.Tls.OpenConnections);
    }

    private static void SetTimeout(VaultTransitOptions options, bool isTimeout) =>
        options.OperationTimeout = isTimeout ? TimeSpan.FromMilliseconds(500) : Never;

    private static void Stall(StrictStand stand, string stage) => stand.Transit.Override = async context =>
    {
        if (stage == "record")
        {
            // The response is complete, but only the header and a few bytes of its TLS record reach the client.
            stand.Tls.BytesUntilStall = 20;
            return false;
        }

        if (stage == "body")
        {
            context.Response.ContentLength = 1000;
            await context.Response.Body.WriteAsync("{\"data\":"u8.ToArray(), context.RequestAborted);
            await context.Response.Body.FlushAsync(context.RequestAborted);
        }

        try
        {
            await Task.Delay(Timeout.Infinite, context.RequestAborted);
        }
        catch (OperationCanceledException)
        {
            // The client closed the connection.
        }

        return true;
    };

    private static async Task AssertEndedAsync(IKeyWrappingProvider provider, bool isTimeout, Func<bool> isReached)
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var operation = StrictStand.WrapAsync(provider, cancellation.Token);
        var startedAt = Stopwatch.GetTimestamp();
        if (isTimeout)
        {
            var error = await Assert.ThrowsAsync<KeyProviderException>(() => operation);
            Assert.Equal(KeyshiftErrorCode.ProviderTimeout, error.Code);
        }
        else
        {
            await StrictStand.WaitAsync(isReached, Ct);
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => operation);
        }

        Assert.True(Stopwatch.GetElapsedTime(startedAt) < TimeSpan.FromSeconds(30));
    }
}
