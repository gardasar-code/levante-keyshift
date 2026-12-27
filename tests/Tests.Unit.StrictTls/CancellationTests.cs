using System.Diagnostics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>Cancellation and the deadline end the operation and close its socket at every stage.</summary>
public sealed class CancellationTests
{
    /// <summary>
    /// Much longer than any test. The clock of the provider moves only when a test moves it, so an operation cannot end before
    /// the stage under test is reached.
    /// </summary>
    private static readonly TimeSpan OperationTimeout = TimeSpan.FromMinutes(5);

    /// <summary>Less than the 5 seconds during which .NET keeps an attempt to connect after its request is canceled.</summary>
    private static readonly TimeSpan AtOnce = TimeSpan.FromSeconds(3);

    private readonly FakeTimeProvider _time = new();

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
            new Uri($"https://127.0.0.1:{server.Port}"), Ct, configure: SetTimeout, configureServices: UseClock);

        await AssertEndedAsync(fixture.Provider, isTimeout, () => server.Received.Length > 0);

        await StrictStand.WaitAsync(() => server.ClosedByClient == server.Connections, Ct, AtOnce);
        StrictTlsTests.AssertOnlyHandshake(server);
    }

    /// <summary>From 5 seconds on, the limit of the connection ends before the operation. It must stay a timeout, not a failed connection.</summary>
    [Fact]
    public async Task Should_Report_Timeout_When_Handshake_Is_Never_Answered()
    {
        await using var server = RawServer.Start();
        await using var fixture = await StrictStand.StartFixtureAsync(
            new Uri($"https://127.0.0.1:{server.Port}"),
            Ct,
            configure: static x => (x.OperationTimeout, x.MaxRetries) = (new VaultTransitOptions().OperationTimeout, 0));

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => StrictStand.WrapAsync(fixture.Provider, Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderTimeout, error.Code);
        Assert.Equal(1, server.Connections);
    }

    [Theory]
    [MemberData(nameof(Stages))]
    public async Task Should_Close_Socket_When_Operation_Ends_During_Response(string stage, bool isTimeout)
    {
        await using var stand = await StrictStand.StartAsync(Ct, SetTimeout, UseClock);
        var isReached = Stall(stand, stage);

        await AssertEndedAsync(stand.Provider, isTimeout, isReached);

        await StrictStand.WaitAsync(() => stand.Tls.OpenConnections == 0, Ct);
    }

    /// <summary>The check of the chain blocks its thread until the CA answers, but the connection must not wait for it.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Close_Socket_When_Operation_Ends_During_Revocation_Check(bool isTimeout)
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "Not verified on this system: macOS does not read CRLs.");
        await using var crl = RawServer.Start();
        await using var stand = await StrictStand.StartAsync(
            Ct,
            x =>
            {
                SetTimeout(x);
                x.CertificateRevocationMode = X509RevocationMode.Online;
            },
            UseClock,
            x => x.IssuePem(IPAddress.Loopback, crl: $"http://127.0.0.1:{crl.Port}/ca.crl"));

        await AssertEndedAsync(stand.Provider, isTimeout, () => crl.Received.Length > 0);

        await StrictStand.WaitAsync(() => stand.Tls.OpenConnections == 0, Ct, AtOnce);
        Assert.Empty(stand.Transit.Requests);
        Assert.Equal(1, stand.Tls.Connections);
    }

    [Fact]
    public async Task Should_Not_Accumulate_Sockets_When_Many_Operations_Are_Canceled()
    {
        await using var server = RawServer.Start();
        await using var silent = await StrictStand.StartFixtureAsync(
            new Uri($"https://127.0.0.1:{server.Port}"), Ct, configure: SetTimeout);
        await using var stand = await StrictStand.StartAsync(Ct, SetTimeout);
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

    private static void SetTimeout(VaultTransitOptions options) => options.OperationTimeout = OperationTimeout;

    /// <returns>Whether the server has sent everything that it sends at this stage.</returns>
    private static Func<bool> Stall(StrictStand stand, string stage)
    {
        var writesBefore = int.MaxValue;
        stand.Transit.Override = context =>
        {
            Volatile.Write(ref writesBefore, stand.Tls.Writes);
            return StallAsync(stand, stage, context);
        };
        return () => stage == "headers"
            ? !stand.Transit.Requests.IsEmpty
            : stand.Tls.Writes > Volatile.Read(ref writesBefore);
    }

    private static async Task<bool> StallAsync(StrictStand stand, string stage, HttpContext context)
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
    }

    private void UseClock(IServiceCollection services) => services.AddSingleton<TimeProvider>(_time);

    private async Task AssertEndedAsync(IKeyWrappingProvider provider, bool isTimeout, Func<bool> isReached)
    {
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var operation = StrictStand.WrapAsync(provider, cancellation.Token);
        await StrictStand.WaitAsync(isReached, Ct);
        Assert.False(operation.IsCompleted);
        var startedAt = Stopwatch.GetTimestamp();
        if (isTimeout)
        {
            _time.Advance(OperationTimeout);
            var error = await Assert.ThrowsAsync<KeyProviderException>(() => operation);
            Assert.Equal(KeyshiftErrorCode.ProviderTimeout, error.Code);
        }
        else
        {
            await cancellation.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => operation);
        }

        Assert.True(Stopwatch.GetElapsedTime(startedAt) < AtOnce);
    }
}
