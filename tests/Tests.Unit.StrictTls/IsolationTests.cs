using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;
using Org.BouncyCastle.Tls;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>The mode of one provider does not change other connections of the process, and requests stay private.</summary>
public sealed class IsolationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("strict first")]
    [InlineData("default first")]
    [InlineData("parallel")]
    public async Task Should_Keep_Other_Connections_When_One_Provider_Requires_Group(string order)
    {
        using var authority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback);
        var platform = (await FakeTransitServer.StartAsync(Ct, certificate)).AddKey(TransitFixture.KeyName);
        await using var platformFixture = await StrictStand.StartFixtureAsync(
            platform.Address, Ct, authority.Pem, server: platform, mode: VaultTlsMode.SystemDefault);
        await using var hybrid = await StrictStand.StartAsync(Ct);
        await using var ordinary = await StrictStand.StartAsync(Ct, groups: [NamedGroup.x25519, NamedGroup.secp256r1]);
        using var http = CreateHttpClient(certificate);
        Func<Task>[] operations =
        [
            () => hybrid.WrapAsync(Ct),
            () => StrictStand.AssertRefusedAsync(ordinary.Provider, Ct),
            () => StrictStand.WrapAsync(platformFixture.Provider, Ct),
            async () =>
            {
                // The path is not one of the server, so any answer proves the connection.
                using var response = await http.GetAsync(new Uri(platform.Address, "/other"), Ct);
                Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
            },
        ];

        for (var i = 0; i < 3; i++)
        {
            if (order == "parallel")
            {
                await Task.WhenAll(operations.Select(static x => x()));
                continue;
            }

            foreach (var operation in order == "strict first" ? operations : operations.Reverse())
            {
                await operation();
            }
        }

        Assert.All(hybrid.Tls.Groups, static x => Assert.Equal("X25519MLKEM768", x));
        Assert.Empty(ordinary.Transit.Requests);
        Assert.Equal(3, ordinary.Tls.Connections);
        Assert.Equal(3, hybrid.Transit.Requests.Count);
        Assert.Equal(6, platform.Requests.Count);
    }

    /// <summary>Connections with a token and a client certificate must not serve another provider of the same server.</summary>
    [Fact]
    public async Task Should_Not_Share_Connection_When_Two_Providers_Use_One_Server()
    {
        using var authority = new TestAuthority();
        await using var first = await StrictStand.StartAsync(Ct, authority: authority);
        await using var second = await StrictStand.StartFixtureAsync(
            first.Tls.Address, Ct, authority.Pem);

        await first.WrapAsync(Ct);
        await StrictStand.WrapAsync(second.Provider, Ct);

        Assert.Equal(2, first.Tls.Connections);
    }

    [Fact]
    [Trait("Acceptance", "T15")]
    public async Task Should_Not_Expose_Token_Or_Key_Name_When_Requests_Are_Observed()
    {
        var captured = new System.Collections.Concurrent.ConcurrentQueue<string>();
        using var activities = new ActivityListener
        {
            ShouldListenTo = static x => x.Name.Contains("System.Net", StringComparison.Ordinal),
            Sample = static (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = x => captured.Enqueue($"activity {x.DisplayName} {string.Join(' ', x.TagObjects)}"),
        };
        ActivitySource.AddActivityListener(activities);
        using var meters = new MeterListener
        {
            InstrumentPublished = static (instrument, listener) =>
            {
                if (instrument.Meter.Name is "System.Net.Http" or VaultTransitDiagnostics.MeterName)
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        meters.SetMeasurementEventCallback<double>(
            (x, _, tags, _) => captured.Enqueue($"metric {x.Name} {string.Join(' ', tags.ToArray())}"));
        meters.SetMeasurementEventCallback<long>(
            (x, _, tags, _) => captured.Enqueue($"metric {x.Name} {string.Join(' ', tags.ToArray())}"));
        meters.Start();
        await using var stand = await StrictStand.StartAsync(Ct);
        await using var refusing = await StrictStand.StartAsync(Ct, groups: [NamedGroup.x25519]);

        await stand.WrapAsync(Ct);
        captured.Enqueue($"exception {await StrictStand.AssertRefusedAsync(refusing.Provider, Ct)}");

        var texts = captured.ToArray();
        Assert.Contains(texts, static x => x.StartsWith("metric keyshift.vault.request.duration", StringComparison.Ordinal));
        Assert.Contains(texts, static x => x.StartsWith("metric http.client", StringComparison.Ordinal));
        Assert.All(texts, static x =>
        {
            Assert.DoesNotContain("token-1", x, StringComparison.Ordinal);
            Assert.DoesNotContain(TransitFixture.KeyName, x, StringComparison.Ordinal);
            Assert.DoesNotContain("/v1/", x, StringComparison.Ordinal);
        });
    }

    private static HttpClient CreateHttpClient(X509Certificate2 expected)
    {
        var handler = new SocketsHttpHandler();
        handler.SslOptions.RemoteCertificateValidationCallback =
            (_, certificate, _, _) => certificate!.GetCertHashString() == expected.Thumbprint;
        return new HttpClient(handler);
    }
}
