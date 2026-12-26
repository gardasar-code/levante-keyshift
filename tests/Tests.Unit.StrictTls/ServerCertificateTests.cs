using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Org.BouncyCastle.Tls;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>The same checks of the server certificate as with the TLS of the platform (<c>TlsTests</c> of the adapter).</summary>
public sealed class ServerCertificateTests : IDisposable
{
    private const string LocalOcspReason = "Not verified on this system: macOS does not ask the OCSP server of a test CA. See PublicSiteTests.";

    private readonly TestAuthority _authority = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public static TheoryData<string> InvalidCertificates => ["other CA", "system trust", "address", "host", "expired", "usage", "RSA key usage"];

    public void Dispose() => _authority.Dispose();

    [Theory]
    [InlineData(false, null)]
    [InlineData(true, null)]
    [InlineData(true, X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment)]
    public async Task Should_Connect_When_Certificate_Is_Issued_By_Configured_Ca(bool isRsa, X509KeyUsageFlags? keyUsage)
    {
        await AssertConnectedAsync(_authority.IssuePem(IPAddress.Loopback, isRsa: isRsa, keyUsage: keyUsage), NoCheck);
    }

    [Theory]
    [InlineData(384)]
    [InlineData(521)]
    public async Task Should_Connect_When_Key_Is_On_Larger_Curve(int ecKeySize)
    {
        await AssertConnectedAsync(_authority.IssuePem(IPAddress.Loopback, ecKeySize: ecKeySize), NoCheck);
    }

    [Theory]
    [InlineData("127.0.0.1")]
    [InlineData("::1")]
    [InlineData("bücher.localhost")]
    public async Task Should_Connect_When_Address_Is(string host)
    {
        var isIp = IPAddress.TryParse(host, out var ip);
        if (!isIp)
        {
            await SkipUnlessResolvedAsync("xn--bcher-kva.localhost");
        }

        await using var transit = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
        var certificate = isIp ? _authority.IssuePem(ip) : _authority.IssuePem(host: "xn--bcher-kva.localhost");
        await using var tls = BouncyCastleServer.Start(transit.Address, certificate, address: ip);
        var address = new UriBuilder("https", host, tls.Port).Uri;
        await using var fixture = await StrictStand.StartFixtureAsync(address, Ct, _authority.Pem, static x =>
        {
            NoCheck(x);
            // Some systems look for a name in .localhost for tens of seconds, and the test does not check the time.
            x.OperationTimeout = TimeSpan.FromMinutes(2);
        });

        await StrictStand.WrapAsync(fixture.Provider, Ct);

        Assert.Single(transit.Requests);
        // The name goes to SNI in ASCII, and RFC 6066 does not allow an IP address there.
        var hello = Assert.Single(tls.ClientHellos);
        Assert.Equal(!isIp, hello.TryGetValue(ExtensionType.server_name, out var name));
        if (!isIp)
        {
            Assert.EndsWith("xn--bcher-kva.localhost", Encoding.ASCII.GetString(name!), StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Should_Connect_When_Ca_Is_In_System_Trust()
    {
        Assert.SkipUnless(
            OperatingSystem.IsLinux() && Environment.GetEnvironmentVariable("DOTNET_RUNNING_IN_CONTAINER") == "true",
            "Not verified on this system: the test adds a CA to the trust store, so it runs only in a container.");
        using var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser, OpenFlags.ReadWrite);
        using var root = X509Certificate2.CreateFromPem(_authority.Pem);
        store.Add(root);
        try
        {
            // .NET looks for changes of the store once in several seconds.
            await Task.Delay(TimeSpan.FromSeconds(6), Ct);
            await AssertConnectedAsync(_authority.IssuePem(IPAddress.Loopback), static x =>
            {
                NoCheck(x);
                x.CaCertificateFile = null;
            });
        }
        finally
        {
            store.Remove(root);
        }
    }

    [Theory]
    [MemberData(nameof(InvalidCertificates))]
    public async Task Should_Refuse_Without_Request_Or_Retry_When_Certificate_Is_Invalid(string reason)
    {
        using var other = new TestAuthority();
        var certificate = reason switch
        {
            "other CA" => other.IssuePem(IPAddress.Loopback),
            "address" => _authority.IssuePem(IPAddress.Parse("192.0.2.1")),
            "host" => _authority.IssuePem(host: "vault.example.invalid"),
            "expired" => _authority.IssuePem(IPAddress.Loopback, isExpired: true),
            "usage" => _authority.IssuePem(IPAddress.Loopback, usage: TestAuthority.ClientUsage),
            "RSA key usage" => _authority.IssuePem(
                IPAddress.Loopback, isRsa: true, keyUsage: X509KeyUsageFlags.KeyEncipherment),
            _ => _authority.IssuePem(IPAddress.Loopback),
        };

        await AssertRefusedAsync(certificate, x =>
        {
            NoCheck(x);
            if (reason == "system trust")
            {
                x.CaCertificateFile = null;
            }
        });
    }

    [Fact]
    public async Task Should_Connect_By_Default_When_Certificate_Is_Not_Revoked()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS checks revocation only through OCSP and does not read CRLs.");
        await using var web = await UrlServer.StartAsync(Ct);
        web.Content = _authority.CreateCrl();

        await AssertConnectedAsync(_authority.IssuePem(IPAddress.Loopback, crl: web.GetUrl("ca.crl")), Online);

        Assert.Contains("/ca.crl", web.Requests);
    }

    [Fact]
    public async Task Should_Refuse_By_Default_When_Certificate_Is_Revoked()
    {
        await using var web = await UrlServer.StartAsync(Ct);
        var certificate = _authority.IssuePem(IPAddress.Loopback, crl: web.GetUrl("ca.crl"));
        using var revoked = X509Certificate2.CreateFromPem(certificate.Pem);
        web.Content = _authority.CreateCrl(revoked);

        await AssertRefusedAsync(certificate, Online);
    }

    [Fact]
    public async Task Should_Connect_By_Default_When_Ocsp_Answers_That_Certificate_Is_Good()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), LocalOcspReason);
        await using var ocsp = await OcspServer.StartAsync(_authority, isRevoked: false, Ct);

        await AssertConnectedAsync(_authority.IssuePem(IPAddress.Loopback, ocsp: ocsp.Url), Online);

        Assert.NotEqual(0, ocsp.Requests);
    }

    [Fact]
    public async Task Should_Refuse_By_Default_When_Ocsp_Answers_That_Certificate_Is_Revoked()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), LocalOcspReason);
        await using var ocsp = await OcspServer.StartAsync(_authority, isRevoked: true, Ct);

        await AssertRefusedAsync(_authority.IssuePem(IPAddress.Loopback, ocsp: ocsp.Url), Online);

        Assert.NotEqual(0, ocsp.Requests);
    }

    [Fact]
    public async Task Should_Refuse_By_Default_When_Ca_Does_Not_Publish_Revocation_Status()
    {
        await AssertRefusedAsync(_authority.IssuePem(IPAddress.Loopback), Online);
    }

    [Fact]
    public async Task Should_Connect_When_Server_Sends_Intermediate_Certificate()
    {
        using var intermediate = _authority.IssueIntermediate();

        await AssertConnectedAsync(intermediate.IssuePem(IPAddress.Loopback), NoCheck, intermediate.Pem);
    }

    [Theory]
    [InlineData(X509RevocationMode.Online)]
    [InlineData(X509RevocationMode.NoCheck)]
    public async Task Should_Not_Download_Intermediate_Certificate_When_Server_Does_Not_Send_It(X509RevocationMode mode)
    {
        await using var web = await UrlServer.StartAsync(Ct);
        using var intermediate = _authority.IssueIntermediate();
        using var certificate = X509Certificate2.CreateFromPem(intermediate.Pem);
        web.Content = certificate.RawData;

        await AssertRefusedAsync(
            intermediate.IssuePem(IPAddress.Loopback, web.GetUrl("ca.crl"), web.GetUrl("ca.crt")),
            x => x.CertificateRevocationMode = mode);

        Assert.Empty(web.Requests);
    }

    private static async Task SkipUnlessResolvedAsync(string host)
    {
        try
        {
            await Dns.GetHostAddressesAsync(host, Ct);
        }
        catch (SocketException)
        {
            Assert.Skip($"Not verified on this system: it does not resolve {host}.");
        }
    }

    private static void NoCheck(VaultTransitOptions options) => options.CertificateRevocationMode = X509RevocationMode.NoCheck;

    /// <summary>The default of the adapter. The stand itself turns the check off.</summary>
    private static void Online(VaultTransitOptions options) =>
        options.CertificateRevocationMode = new VaultTransitOptions().CertificateRevocationMode;

    private async Task AssertConnectedAsync(
        IssuedCertificate certificate, Action<VaultTransitOptions> configure, params string[] intermediates)
    {
        await using var transit = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
        await using var tls = BouncyCastleServer.Start(transit.Address, certificate, intermediates: intermediates);
        await using var fixture = await StrictStand.StartFixtureAsync(tls.Address, Ct, _authority.Pem, configure);

        await StrictStand.WrapAsync(fixture.Provider, Ct);

        Assert.Single(transit.Requests);
    }

    private async Task AssertRefusedAsync(IssuedCertificate certificate, Action<VaultTransitOptions> configure)
    {
        await using var transit = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
        await using var tls = BouncyCastleServer.Start(transit.Address, certificate);
        await using var fixture = await StrictStand.StartFixtureAsync(tls.Address, Ct, _authority.Pem, configure);

        await StrictStand.AssertRefusedAsync(fixture.Provider, Ct);

        Assert.Empty(transit.Requests);
        Assert.Equal(1, tls.Connections);
    }
}
