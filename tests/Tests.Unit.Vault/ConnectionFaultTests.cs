using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>Broken connections: one of them must not stop the provider.</summary>
[Trait("Acceptance", "T08")]
public sealed class ConnectionFaultTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static TheoryData<Exception, bool> Failures => new()
    {
        { new HttpRequestException(HttpRequestError.ConnectionError), true },
        { new HttpRequestException(HttpRequestError.NameResolutionError), true },
        { new HttpRequestException(HttpRequestError.ResponseEnded), true },
        { new HttpRequestException(HttpRequestError.HttpProtocolError), true },
        { new HttpIOException(HttpRequestError.ResponseEnded), true },
        { new HttpRequestException("", new IOException("", new SocketException())), true },
        { new IOException("", new SocketException()), true },
        { new HttpRequestException(HttpRequestError.SecureConnectionError, "", new AuthenticationException()), false },
        { new HttpRequestException(HttpRequestError.ConfigurationLimitExceeded), false },
        { new HttpIOException(HttpRequestError.InvalidResponse), false },
        { new IOException(), false },
    };

    public void Dispose() => _directory.Delete(recursive: true);

    [Fact]
    public async Task Should_Open_New_Connection_When_Shared_One_Goes_Silent()
    {
        var protocols = new ConcurrentQueue<string>();
        await using var stand = await StartAsync(TimeSpan.FromSeconds(1));
        stand.Fixture.Server.Override = context =>
        {
            protocols.Enqueue(context.Request.Protocol);
            return Task.FromResult(false);
        };
        await WrapUntilSuccessAsync(stand.Fixture);
        Assert.All(protocols, static x => Assert.Equal("HTTP/2", x));
        var accepted = stand.Proxy.Accepted;

        stand.Proxy.Break(ConnectionFault.Silent);
        await WrapUntilSuccessAsync(stand.Fixture);

        // Not exactly one more: on a loaded machine a handshake may not fit into the timeout, and the next attempt opens another one.
        Assert.True(stand.Proxy.Accepted > accepted);
    }

    [Fact]
    public async Task Should_Serve_Other_Operations_When_One_Handshake_Is_Never_Answered()
    {
        // The first TLS connection of a process is much slower than the next ones. It must not take the time of the second operation.
        await using (var warmUp = await StartAsync(TimeSpan.FromMinutes(1)))
        {
            await WrapAsync(warmUp.Fixture);
        }

        await using var stand = await StartAsync(TimeSpan.FromSeconds(4.5), ConnectionFault.Silent);

        var first = Record.ExceptionAsync(() => WrapAsync(stand.Fixture));

        // The handshake is given up after 4.5 seconds, so the second operation has 3.5 more for its own connection. Without that limit
        // .NET gives up 5 seconds after the first operation ends, which is too late for the second one. So do not repeat it here.
        await Task.Delay(TimeSpan.FromSeconds(3.5), Ct);
        await WrapAsync(stand.Fixture);

        Assert.Equal(KeyshiftErrorCode.ProviderTimeout, Assert.IsType<KeyProviderException>(await first).Code);
        Assert.Equal(2, stand.Proxy.Accepted);
    }

    [Theory]
    [InlineData(ConnectionFault.ResetRequest, false)]
    [InlineData(ConnectionFault.ResetRequest, true)]
    [InlineData(ConnectionFault.ResetResponse, false)]
    [InlineData(ConnectionFault.ResetResponse, true)]
    public async Task Should_Retry_When_Connection_Is_Reset(object fault, bool isReused)
    {
        using var retries = new VaultMetrics("keyshift.vault.retries");
        var server = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
        using var proxy = new FaultyProxy(server.Address.Port, isReused ? ConnectionFault.None : (ConnectionFault)fault);
        await using var fixture = await TransitFixture.StartAsync(
            Ct, x => x.Address = new Uri($"http://127.0.0.1:{proxy.Port}"), retries.Register, server);
        if (isReused)
        {
            await WrapAsync(fixture);
            proxy.Break((ConnectionFault)fault);
        }

        await WrapAsync(fixture);

        Assert.Equal(["operation=encrypt provider.id=vault-a reason=backoff"], retries.Measurements);
        Assert.Equal(2, proxy.Accepted);
    }

    [Theory]
    [MemberData(nameof(Failures), DisableDiscoveryEnumeration = true)]
    public void Should_Tell_Connection_Failure_From_Refusal(Exception exception, bool isConnectionFailure) =>
        Assert.Equal(isConnectionFailure, TransitClient.IsConnectionFailure(exception));

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public void Should_Limit_Number_And_Age_Of_Connections(bool hasConnector)
    {
        var options = new VaultTransitOptions { Address = new Uri("https://127.0.0.1:1"), MaxConcurrency = 7 };
        using var telemetry = new VaultTelemetry("vault-a", null);
        using var transport = new TransitTransport(
            options, telemetry, TimeProvider.System, hasConnector ? new UnusedConnector() : null);

        using var connections = transport.Acquire();

        // The age makes the pool look up the address of the server again.
        Assert.Equal(7, connections.Handler.MaxConnectionsPerServer);
        Assert.Equal(TimeSpan.FromMinutes(5), connections.Handler.PooledConnectionLifetime);
    }

    /// <summary>.NET prolongs an unfinished connection of an ended request, unless its limit is below 5 seconds.</summary>
    [Theory]
    [InlineData(1000, 1000)]
    [InlineData(4999, 4999)]
    [InlineData(5000, 4900)]
    [InlineData(60_000, 59_900)]
    public void Should_Give_Up_Connection_Before_Operation_When_Platform_Could_Prolong_It(int operation, int connection)
    {
        var options = new VaultTransitOptions
        {
            Address = new Uri("https://127.0.0.1:1"),
            OperationTimeout = TimeSpan.FromMilliseconds(operation),
        };
        using var telemetry = new VaultTelemetry("vault-a", null);
        using var transport = new TransitTransport(options, telemetry, TimeProvider.System, connector: null);

        using var connections = transport.Acquire();

        Assert.Equal(TimeSpan.FromMilliseconds(connection), connections.Handler.ConnectTimeout);
    }

    [Fact]
    public async Task Should_Replace_Silent_Handshake_In_Time_When_Timeout_Is_Default()
    {
        await using var stand = await StartAsync(new VaultTransitOptions().OperationTimeout, ConnectionFault.Silent);

        var first = Record.ExceptionAsync(() => WrapAsync(stand.Fixture));
        await Task.Delay(TimeSpan.FromSeconds(3.5), Ct);

        // Its deadline is 8.5 seconds after the start. A prolonged handshake would hold it for 10.
        await WrapAsync(stand.Fixture);

        Assert.Equal(KeyshiftErrorCode.ProviderTimeout, Assert.IsType<KeyProviderException>(await first).Code);
    }

    [Fact]
    public async Task Should_Finish_Operation_When_Provider_Is_Disposed_During_It()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        var entered = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        fixture.Server.Override = async _ =>
        {
            entered.SetResult();
            await release.Task;
            return false;
        };
        var running = WrapAsync(fixture);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);

        ((IDisposable)fixture.Provider).Dispose();
        release.SetResult();

        await running;
    }

    [Fact]
    public async Task Should_End_With_Temporary_Failure_When_Provider_Is_Disposed_Before_Retry()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x => x.RetryBaseDelay = TimeSpan.Zero);
        fixture.Server.Override = context =>
        {
            ((IDisposable)fixture.Provider).Dispose();
            ((IDisposable)fixture.Provider).Dispose();
            context.Response.StatusCode = (int)HttpStatusCode.ServiceUnavailable;
            return Task.FromResult(true);
        };

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
        Assert.True(error.IsTransient);
        Assert.IsType<ObjectDisposedException>(error.InnerException);
        var next = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));
        Assert.Equal((KeyshiftErrorCode.ProviderUnavailable, true), (next.Code, next.IsTransient));
    }

    [Fact]
    public async Task Should_End_With_Temporary_Failure_When_Provider_Is_Disposed_Between_Requests_Of_Rewrap()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x =>
        {
            x.EnableRewrap = true;
            x.Keys[0].ContextBinding = true;
        });
        using var key = SecretKey.Generate();
        var context = TransitFixture.Context();
        var wrapped = await fixture.Provider.WrapAsync(key, context, Ct);
        fixture.Server.RotateKey(TransitFixture.KeyName);
        fixture.Server.Override = _ =>
        {
            ((IDisposable)fixture.Provider).Dispose();
            return Task.FromResult(false);
        };

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => fixture.Provider.RewrapAsync(wrapped, context, Ct));

        Assert.Equal((KeyshiftErrorCode.ProviderUnavailable, true), (error.Code, error.IsTransient));
        Assert.EndsWith("/decrypt/" + TransitFixture.KeyName, fixture.Server.Requests.Last().Path, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Should_End_With_Temporary_Failure_When_Provider_Is_Disposed_While_Operation_Is_Queued()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x => x.MaxConcurrency = 1);
        var entered = new TaskCompletionSource();
        var release = new TaskCompletionSource();
        fixture.Server.Override = async _ =>
        {
            entered.SetResult();
            await release.Task;
            return false;
        };
        var running = WrapAsync(fixture);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        var queued = WrapAsync(fixture);

        ((IDisposable)fixture.Provider).Dispose();
        release.SetResult();

        await running;
        var error = await Assert.ThrowsAsync<KeyProviderException>(() => queued);
        Assert.Equal((KeyshiftErrorCode.ProviderUnavailable, true), (error.Code, error.IsTransient));
    }

    [Fact]
    public async Task Should_Keep_Connections_Of_Running_Request_When_Transport_Is_Disposed_Twice()
    {
        var options = new VaultTransitOptions { Address = new Uri("https://127.0.0.1:1") };
        using var telemetry = new VaultTelemetry("vault-a", null);
        var transport = new TransitTransport(options, telemetry, TimeProvider.System, connector: null);
        using var connections = transport.Acquire();

        transport.Dispose();
        transport.Dispose();

        // Closed connections would answer with ObjectDisposedException.
        using var request = new HttpRequestMessage(HttpMethod.Get, options.Address);
        await Assert.ThrowsAsync<HttpRequestException>(() => connections.Http.SendAsync(request, Ct));
        Assert.Throws<ObjectDisposedException>(() => transport.Acquire());
    }

    private async Task<Stand> StartAsync(TimeSpan timeout, ConnectionFault firstFault = ConnectionFault.None)
    {
        using var authority = new TestAuthority();
        var certificate = authority.Issue(IPAddress.Loopback);
        var ca = Path.Combine(_directory.FullName, "ca.crt");
        await File.WriteAllTextAsync(ca, authority.Pem, Ct);
        var server = (await FakeTransitServer.StartAsync(Ct, certificate)).AddKey(TransitFixture.KeyName);
        var proxy = new FaultyProxy(server.Address.Port, firstFault);
        var fixture = await TransitFixture.StartAsync(
            Ct,
            x =>
            {
                x.Address = new Uri($"https://127.0.0.1:{proxy.Port}");
                x.AllowInsecureHttp = false;
                x.CaCertificateFile = ca;
                x.CertificateRevocationMode = X509RevocationMode.NoCheck;
                x.OperationTimeout = timeout;
            },
            server: server);
        return new Stand(fixture, proxy, certificate);
    }

    private static async Task WrapAsync(TransitFixture fixture)
    {
        using var key = SecretKey.Generate();
        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);
    }

    /// <summary>Repeats temporary failures, as an application does. How many there are depends on the load of the machine.</summary>
    private static async Task WrapUntilSuccessAsync(TransitFixture fixture)
    {
        var clock = Stopwatch.StartNew();
        while (true)
        {
            try
            {
                await WrapAsync(fixture);
                return;
            }
            catch (KeyProviderException exception) when (exception.IsTransient && clock.Elapsed < TimeSpan.FromSeconds(30))
            {
                // The next attempt.
            }
        }
    }

    private sealed class UnusedConnector : ITlsConnector
    {
        public string Mode => "";

        public ValueTask<TlsConnection> ConnectAsync(
            string host, int port, SslClientAuthenticationOptions options, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }

    private sealed record Stand(TransitFixture Fixture, FaultyProxy Proxy, X509Certificate2 Certificate) : IAsyncDisposable
    {
        public async ValueTask DisposeAsync()
        {
            Proxy.Dispose();
            await Fixture.DisposeAsync();
            Certificate.Dispose();
        }
    }
}
