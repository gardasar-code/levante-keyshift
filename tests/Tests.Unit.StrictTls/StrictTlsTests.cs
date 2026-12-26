using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>The hybrid group is required, and nothing leaves the process without it.</summary>
public sealed class StrictTlsTests
{
    private const string Token = "token-1";

    private static readonly byte[] HandshakeFailure = [21, 3, 3, 0, 2, 2, 40];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>What a server that does not complete the handshake may answer to a ClientHello.</summary>
    public static TheoryData<string, byte[]?> BrokenServers => new()
    {
        { "closes", null },
        { "alert", HandshakeFailure },
        { "http", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"u8.ToArray() },
        { "garbage", new byte[1024] },
    };

    [Fact]
    public async Task Should_Write_And_Read_When_Server_Has_Only_Hybrid_Group()
    {
        await using var stand = await StrictStand.StartAsync(Ct, configureServices: static x => x.AddMetrics());
        using var key = SecretKey.Generate();
        using var restored = SecretKey.CreateEmpty();
        Assert.Equal("vault-a require_x25519mlkem768 unknown", stand.GetTlsInfo());

        var wrapped = await stand.Provider.WrapAsync(key, TransitFixture.Context(), Ct);
        await stand.Provider.UnwrapAsync(wrapped, restored, TransitFixture.Context(), Ct);

        Assert.Equal(key.DangerousGetBuffer(), restored.DangerousGetBuffer());

        // The second request used the pooled connection, so both had the confirmed group.
        Assert.Equal(2, stand.Transit.Requests.Count);
        Assert.Equal(1, stand.Tls.Connections);
        Assert.Equal("X25519MLKEM768", Assert.Single(stand.Tls.Groups));
        Assert.Equal("vault-a require_x25519mlkem768 X25519MLKEM768", stand.GetTlsInfo());
    }

    [Fact]
    public async Task Should_Satisfy_Provider_Contract_When_Group_Is_Required()
    {
        await using var stand = await StrictStand.StartAsync(Ct, static x => x.EnableRewrap = true);

        var contract = new KeyWrappingProviderContract(stand.Provider, TransitFixture.KeyId, "missing");
        await contract.VerifyAllAsync(Ct);
        await contract.VerifyRewrapAsync(
            _ =>
            {
                stand.Transit.RotateKey(TransitFixture.KeyName);
                return Task.CompletedTask;
            },
            Ct);

        Assert.All(stand.Tls.Groups, static x => Assert.Equal("X25519MLKEM768", x));
    }

    [Fact]
    public async Task Should_Transfer_Batch_When_It_Does_Not_Fit_Into_One_Record()
    {
        await using var stand = await StrictStand.StartAsync(Ct);
        var keys = Enumerable.Range(0, 128).Select(static _ => SecretKey.Generate()).ToArray();
        var batch = (IBatchKeyWrappingProvider)stand.Provider;

        var wrapped = await batch.WrapBatchAsync(
            TransitFixture.KeyId, [.. keys.Select(static x => new WrapBatchItem(x, TransitFixture.Context().Binding))], Ct);
        var restored = keys.Select(static _ => SecretKey.CreateEmpty()).ToArray();
        var errors = await batch.UnwrapBatchAsync(
            TransitFixture.KeyId,
            [.. wrapped.Select((x, i) => new UnwrapBatchItem(x.WrappedKey, restored[i], TransitFixture.Context().Binding))],
            Ct);

        Assert.All(errors, static x => Assert.Null(x.Error));
        Assert.Equal(
            keys.Select(static x => Convert.ToHexString(x.DangerousGetBuffer())),
            restored.Select(static x => Convert.ToHexString(x.DangerousGetBuffer())));
        Assert.Equal(1, stand.Tls.Connections);
    }

    [Theory]
    [InlineData(NamedGroup.x25519)]
    [InlineData(NamedGroup.secp256r1)]
    [InlineData(NamedGroup.MLKEM768)]
    [InlineData(NamedGroup.SecP256r1MLKEM768)]
    [InlineData(NamedGroup.x25519, NamedGroup.secp256r1, NamedGroup.secp384r1)]
    public async Task Should_Refuse_Without_Request_Or_Retry_When_Server_Lacks_Group(params int[] groups)
    {
        await using var stand = await StrictStand.StartAsync(
            Ct, configureServices: static x => x.AddMetrics(), groups: groups);

        var error = await StrictStand.AssertRefusedAsync(stand.Provider, Ct);

        Assert.IsType<AuthenticationException>(error.InnerException!.InnerException);
        Assert.Empty(stand.Transit.Requests);
        Assert.Empty(stand.Tls.Groups);
        Assert.Equal(1, stand.Tls.Connections);
        Assert.Equal("vault-a require_x25519mlkem768 unknown", stand.GetTlsInfo());
    }

    [Fact]
    public async Task Should_Offer_Only_Hybrid_Group_And_Tls13_When_Connecting()
    {
        await using var stand = await StrictStand.StartAsync(
            Ct,
            x => x.Address = new UriBuilder(x.Address!) { Host = "localhost" }.Uri,
            issue: static x => x.IssuePem(host: "localhost"));

        await stand.WrapAsync(Ct);

        var hello = Assert.Single(stand.Tls.ClientHellos);
        Assert.Equal([NamedGroup.X25519MLKEM768], TlsExtensionsUtilities.GetSupportedGroupsExtension(hello));
        Assert.Equal([ProtocolVersion.TLSv13], TlsExtensionsUtilities.GetSupportedVersionsExtensionClient(hello));
        Assert.Equal(
            [NamedGroup.X25519MLKEM768], TlsExtensionsUtilities.GetKeyShareClientHello(hello).Select(static x => x.NamedGroup));
        Assert.Equal([ProtocolName.Http_1_1], TlsExtensionsUtilities.GetAlpnExtensionClient(hello));
        Assert.Equal(
            "localhost",
            System.Text.Encoding.ASCII.GetString(Assert.Single(TlsExtensionsUtilities.GetServerNameExtensionClient(hello)).NameData));
    }

    [Fact]
    public async Task Should_Make_Full_Handshake_When_Connection_Is_Not_First()
    {
        await using var stand = await StrictStand.StartAsync(Ct);

        // The server closes the connection after the response, so the next request needs a new one.
        stand.Transit.Override = static context =>
        {
            context.Response.Headers.Connection = "close";
            return Task.FromResult(false);
        };
        await stand.WrapAsync(Ct);
        await stand.WrapAsync(Ct);

        Assert.Equal(["X25519MLKEM768", "X25519MLKEM768"], stand.Tls.Groups);
        Assert.All(stand.Tls.ClientHellos, static x =>
        {
            Assert.DoesNotContain(ExtensionType.pre_shared_key, x.Keys);
            Assert.DoesNotContain(ExtensionType.early_data, x.Keys);
            Assert.DoesNotContain(ExtensionType.session_ticket, x.Keys);
        });
    }

    [Theory]
    [InlineData(NamedGroup.x25519, true)]
    [InlineData(-1, true)]
    [InlineData(NamedGroup.X25519MLKEM768, false)]
    public void Should_Refuse_Result_When_Group_Or_Version_Is_Not_Required_One(int group, bool isTls13)
    {
        var version = isTls13 ? ProtocolVersion.TLSv13 : ProtocolVersion.TLSv12;

        Assert.Throws<TlsFatalAlert>(() => StrictTlsClient.CheckNegotiated(version, group));
    }

    /// <summary>
    /// The strict client offers one group and cannot get another, so it takes over the finished handshake of a client that can.
    /// </summary>
    [Theory]
    [InlineData(NamedGroup.X25519MLKEM768, true)]
    [InlineData(NamedGroup.x25519, false)]
    public async Task Should_Check_Group_When_Handshake_Completes(int group, bool isAccepted)
    {
        await using var stand = await StrictStand.StartAsync(Ct, groups: [group]);
        using var connection = new TcpClient();
        await connection.ConnectAsync(IPAddress.Loopback, stand.Tls.Port, Ct);

        var error = await Record.ExceptionAsync(() => Task.Run(
            () => new TlsClientProtocol(connection.GetStream()).Connect(new AnyGroupClient(group)), Ct));

        Assert.Equal(isAccepted, error is null);
        if (error is not null)
        {
            Assert.Contains("required group", Assert.IsType<TlsFatalAlert>(error).Message, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Should_Close_Socket_And_Report_IOException_When_Server_Resets_Connection()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp);
        await using var stream = new StrictTlsStream(socket);
        await socket.ConnectAsync(listener.LocalEndpoint, Ct);

        // Unlike TcpClient, a socket closed this way sends no FIN before RST. After a FIN, Linux reports the end of the stream.
        (await listener.AcceptSocketAsync(Ct)).Close(0);

        var error = await Assert.ThrowsAsync<IOException>(async () => await stream.ReadExactlyAsync(new byte[1], Ct));

        Assert.IsType<SocketException>(error.InnerException);
        Assert.True(socket.SafeHandle.IsClosed);
    }

    [Theory]
    [MemberData(nameof(BrokenServers))]
    public async Task Should_Send_Nothing_But_Handshake_When_Handshake_Fails(string name, byte[]? reply)
    {
        await using var server = RawServer.Start(reply, closesAfterReply: name == "closes");
        await using var fixture = await StrictStand.StartFixtureAsync(new Uri($"https://127.0.0.1:{server.Port}"), Ct);

        var error = await StrictStand.AssertRefusedAsync(fixture.Provider, Ct);

        Assert.IsType<AuthenticationException>(error.InnerException!.InnerException);
        Assert.Equal(1, server.Connections);
        AssertOnlyHandshake(server);
    }

    [Fact]
    public async Task Should_Refuse_Without_Request_When_Server_Does_Not_Own_Certificate_Key()
    {
        await using var stand = await StrictStand.StartAsync(
            Ct,
            issue: static x => x.IssuePem(IPAddress.Loopback) with { PrivateKey = x.IssuePem(IPAddress.Loopback).PrivateKey });

        var error = await StrictStand.AssertRefusedAsync(stand.Provider, Ct);

        Assert.Equal(AlertDescription.decrypt_error, GetAlert(error).AlertDescription);
        Assert.Empty(stand.Transit.Requests);
        Assert.Equal(1, stand.Tls.Connections);
    }

    [Fact]
    public async Task Should_Refuse_Without_Second_Hello_When_Server_Asks_For_Other_Group()
    {
        await using var server = RawServer.Start(CreateHelloRetryRequest);
        await using var fixture = await StrictStand.StartFixtureAsync(new Uri($"https://127.0.0.1:{server.Port}"), Ct);

        var alert = GetAlert(await StrictStand.AssertRefusedAsync(fixture.Provider, Ct));

        // The library reports any malformed message with the same alert, so the text shows that it reached the group.
        Assert.Equal(AlertDescription.illegal_parameter, alert.AlertDescription);
        Assert.Contains("key_share", alert.Message, StringComparison.Ordinal);
        await StrictStand.WaitAsync(() => server.ClosedByClient == 1, Ct);
        Assert.Equal(1, server.Connections);
        AssertOnlyHandshake(server);
    }

    /// <summary>The internal address is http. A proxy for it would get the token in plaintext.</summary>
    [Fact]
    public async Task Should_Ignore_System_Proxy_When_It_Is_Set()
    {
        await using var proxy = RawServer.Start();
        await using var stand = await StrictStand.StartAsync(Ct);
        var previous = HttpClient.DefaultProxy;
        HttpClient.DefaultProxy = new PortProxy(new Uri($"http://127.0.0.1:{proxy.Port}"), stand.Tls.Port);
        try
        {
            await stand.WrapAsync(Ct);
        }
        finally
        {
            HttpClient.DefaultProxy = previous;
        }

        Assert.Equal(0, proxy.Connections);
        Assert.Single(stand.Transit.Requests);
        Assert.Single(stand.Tls.Groups);
    }

    [Fact]
    public async Task Should_Not_Follow_Redirect_When_Server_Sends_It()
    {
        await using var other = RawServer.Start();
        await using var stand = await StrictStand.StartAsync(Ct);
        stand.Transit.Override = context =>
        {
            context.Response.StatusCode = StatusCodes.Status307TemporaryRedirect;
            context.Response.Headers.Location = $"http://127.0.0.1:{other.Port}/";
            context.Response.Headers.AltSvc = $"h3=\":{other.Port}\"";
            return Task.FromResult(true);
        };

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => stand.WrapAsync(Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
        Assert.Equal(0, other.Connections);
        Assert.Single(stand.Transit.Requests);
    }

    [Fact]
    public async Task Should_Reject_Response_When_It_Is_Too_Large()
    {
        await using var stand = await StrictStand.StartAsync(Ct);
        stand.Transit.Override = static async context =>
        {
            await context.Response.Body.WriteAsync(new byte[100 * 1024], context.RequestAborted);
            return true;
        };

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => stand.WrapAsync(Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
    }

    [Fact]
    public async Task Should_Send_Address_From_Options_When_Request_Is_Sent()
    {
        await using var stand = await StrictStand.StartAsync(Ct);
        string? host = null;
        stand.Transit.Override = context =>
        {
            host = context.Request.Host.Value;
            return Task.FromResult(false);
        };

        await stand.WrapAsync(Ct);

        Assert.Equal(stand.Tls.Address.Authority, host);
    }

    [Theory]
    [InlineData("https://bücher.example:8200", "xn--bcher-kva.example:8200", "xn--bcher-kva.example")]
    [InlineData("https://bücher.example", "xn--bcher-kva.example", "xn--bcher-kva.example")]
    [InlineData("https://[::1]:8200", "[::1]:8200", "::1")]
    [InlineData("https://[::1]", "[::1]", "::1")]
    [InlineData("https://[fe80::1%1]:8200", "[fe80::1]:8200", "fe80::1%1")]
    public async Task Should_Send_Ascii_Host_When_Address_Is_International_Or_Ipv6(string address, string header, string host)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        string? received = null;
        fixture.Server.Override = context =>
        {
            received = context.Request.Headers.Host;
            return Task.FromResult(false);
        };
        var options = new VaultTransitOptions
        {
            Address = new Uri(address),
            TokenFile = fixture.TokenFile,
            Keys = { new VaultTransitKeyOptions { KeyId = TransitFixture.KeyId, TransitKeyName = TransitFixture.KeyName } },
        };
        var connector = new PlainConnector(fixture.Server.Address.Port);
        using var provider = new VaultTransitProvider("vault-a", options, null, TimeProvider.System, connector);

        await StrictStand.WrapAsync(provider, Ct);

        Assert.Equal(header, received);
        Assert.Equal(host, connector.Host);
    }

    [Fact]
    public async Task Should_Retry_When_There_Is_No_Tcp_Connection()
    {
        using var closed = new TcpListener(IPAddress.Loopback, 0);
        closed.Start();
        var port = ((IPEndPoint)closed.LocalEndpoint).Port;
        closed.Stop();
        // Windows retries SYN for about two seconds in each attempt, and three attempts do not fit into the default deadline.
        await using var fixture = await StrictStand.StartFixtureAsync(
            new Uri($"https://127.0.0.1:{port}"),
            Ct,
            configure: static x => x.OperationTimeout = TimeSpan.FromMinutes(1),
            configureServices: static x => x.AddMetrics());
        using var retries = new Microsoft.Extensions.Diagnostics.Metrics.Testing.MetricCollector<long>(
            fixture.Services.GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>(),
            VaultTransitDiagnostics.MeterName,
            "keyshift.vault.retries");

        await StrictStand.AssertRefusedAsync(fixture.Provider, Ct);

        Assert.Equal(2, retries.GetMeasurementSnapshot().Count);
    }

    [Fact]
    public async Task Should_Report_Error_When_Http_Is_Allowed()
    {
        await using var fixture = await StrictStand.StartFixtureAsync(
            new Uri("http://127.0.0.1:1"), Ct, configure: static x => x.AllowInsecureHttp = true);

        var error = Assert.Throws<OptionsValidationException>(() => fixture.Provider);

        Assert.Contains(error.Failures, static x => x.StartsWith("LKS5421", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Should_Use_Platform_Tls_When_Mode_Is_System_Default()
    {
        using var authority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback);
        var server = (await FakeTransitServer.StartAsync(Ct, certificate)).AddKey(TransitFixture.KeyName);
        await using var fixture = await StrictStand.StartFixtureAsync(
            server.Address,
            Ct,
            authority.Pem,
            configureServices: static x => x.AddMetrics(),
            server: server,
            mode: VaultTlsMode.SystemDefault);

        await StrictStand.WrapAsync(fixture.Provider, Ct);

        Assert.Single(server.Requests);
        Assert.Equal("vault-a system_default unknown", StrictStand.GetTlsInfo(fixture.Services));
    }

    [Fact]
    public async Task Should_Report_No_Tls_When_Address_Is_Http()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, configureServices: static x => x.AddMetrics());
        _ = fixture.Provider;

        Assert.Equal("vault-a none unknown", StrictStand.GetTlsInfo(fixture.Services));
    }

    [Fact]
    public void Should_Report_Error_When_Mode_Is_Unknown() =>
        Assert.Throws<ArgumentOutOfRangeException>(
            () => new ServiceCollection().AddKeyshiftVaultTransit("vault-a", static _ => { }, (VaultTlsMode)2));

    internal static void AssertOnlyHandshake(RawServer server)
    {
        Assert.Equal(22, server.Received[0]);
        Assert.DoesNotContain("POST", server.ReceivedText, StringComparison.Ordinal);
        Assert.DoesNotContain("Vault", server.ReceivedText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(Token, server.ReceivedText, StringComparison.Ordinal);
        Assert.DoesNotContain(TransitFixture.KeyName, server.ReceivedText, StringComparison.Ordinal);
    }

    private static TlsFatalAlert GetAlert(KeyProviderException error) =>
        Assert.IsType<TlsFatalAlert>(error.InnerException!.InnerException!.InnerException);

    /// <summary>A valid answer (RFC 8446, section 4.1.4) that selects x25519, which the client did not offer.</summary>
    private static byte[] CreateHelloRetryRequest(byte[] clientHello)
    {
        // Record header, message header, version and random come before the session identifier.
        const int sessionIdOffset = 5 + 4 + 2 + 32;
        var sessionId = clientHello.AsSpan(sessionIdOffset, 1 + clientHello[sessionIdOffset]);
        byte[] body =
        [
            3, 3,
            .. System.Security.Cryptography.SHA256.HashData("HelloRetryRequest"u8),
            .. sessionId,
            0x13, 0x02, // TLS_AES_256_GCM_SHA384
            0,
            0, 12,
            0, 43, 0, 2, 3, 4, // supported_versions: TLS 1.3
            0, 51, 0, 2, 0, 29, // key_share: x25519
        ];
        return [22, 3, 3, 0, (byte)(body.Length + 4), 2, 0, 0, (byte)body.Length, .. body];
    }

    /// <summary>Accepts any certificate and lets the strict client judge the result of the handshake.</summary>
    private sealed class AnyGroupClient(int group) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
    {
        public override TlsAuthentication GetAuthentication() => new NoAuthentication();

        public override void NotifyHandshakeComplete()
        {
            base.NotifyHandshakeComplete();
            var client = new StrictTlsClient("127.0.0.1", new SslClientAuthenticationOptions());
            client.Init(m_context);
            client.NotifyHandshakeComplete();
        }

        protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => [group];
    }

    private sealed class NoAuthentication : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate)
        {
        }

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) => null!;
    }

    /// <summary>Connects to a plain server whatever the address is: test names do not resolve.</summary>
    private sealed class PlainConnector(int port) : ITlsConnector
    {
        public string? Host { get; private set; }

        public string Mode => "test";

        public async ValueTask<TlsConnection> ConnectAsync(
            string host, int _, SslClientAuthenticationOptions options, CancellationToken cancellationToken)
        {
            Host = host;
            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
            return new TlsConnection(client.GetStream(), "test");
        }
    }

    /// <summary>Proxy of the process for one port: other tests run at the same time.</summary>
    private sealed class PortProxy(Uri proxy, int port) : IWebProxy
    {
        public ICredentials? Credentials { get; set; }

        public Uri GetProxy(Uri destination) => proxy;

        public bool IsBypassed(Uri host) => host.Port != port;
    }
}
