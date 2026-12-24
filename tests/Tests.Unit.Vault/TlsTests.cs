using System.Net;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed class TlsTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _directory.Delete(recursive: true);

    [Fact]
    public async Task Should_Connect_When_Server_Certificate_Is_Issued_By_Configured_Ca()
    {
        using var authority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback);

        Assert.Null(await ConnectAsync(certificate, authority, X509RevocationMode.NoCheck));
    }

    [Fact]
    public async Task Should_Refuse_Without_Retry_When_Ca_Or_Host_Name_Does_Not_Match()
    {
        using var authority = new TestAuthority();
        using var otherAuthority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback);
        using var wrongHost = authority.Issue(IPAddress.Parse("192.0.2.1"));

        foreach (var (server, ca) in new[] { (certificate, otherAuthority), (certificate, null), (wrongHost, authority) })
        {
            AssertRefused(await ConnectAsync(server, ca, X509RevocationMode.NoCheck));
        }
    }

    [Fact]
    public async Task Should_Connect_By_Default_When_Certificate_Is_Not_Revoked()
    {
        Assert.SkipWhen(OperatingSystem.IsMacOS(), "macOS checks revocation only through OCSP and does not read CRLs.");
        await using var web = await UrlServer.StartAsync(Ct);
        using var authority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback, crl: web.GetUrl("ca.crl"));
        web.Content = authority.CreateCrl();

        Assert.Null(await ConnectAsync(certificate, authority));

        Assert.Contains("/ca.crl", web.Requests);
    }

    [Fact]
    public async Task Should_Refuse_By_Default_When_Certificate_Is_Revoked()
    {
        await using var web = await UrlServer.StartAsync(Ct);
        using var authority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback, crl: web.GetUrl("ca.crl"));
        web.Content = authority.CreateCrl(certificate);

        AssertRefused(await ConnectAsync(certificate, authority));
    }

    [Fact]
    public async Task Should_Refuse_By_Default_When_Ca_Does_Not_Publish_Revocation_Status()
    {
        using var authority = new TestAuthority();
        using var certificate = authority.Issue(IPAddress.Loopback);

        AssertRefused(await ConnectAsync(certificate, authority));
    }

    /// <summary>Whoever intercepts the connection must not choose where the application host sends requests.</summary>
    [Theory]
    [InlineData(true, X509RevocationMode.Online)]
    [InlineData(true, X509RevocationMode.NoCheck)]
    [InlineData(false, X509RevocationMode.Online)]
    [InlineData(false, X509RevocationMode.NoCheck)]
    public async Task Should_Not_Request_Addresses_From_Certificate_When_Issuer_Is_Not_Trusted(
        bool hasCaFile, X509RevocationMode mode)
    {
        await using var web = await UrlServer.StartAsync(Ct);
        using var authority = new TestAuthority();
        using var attacker = new TestAuthority();
        using var certificate = attacker.Issue(IPAddress.Loopback, web.GetUrl("ca.crl"), web.GetUrl("ca.crt"));
        web.Content = attacker.CreateCrl();

        // Kestrel itself requests the issuer when it loads its certificate, so only later requests count.
        AssertRefused(await ConnectAsync(certificate, hasCaFile ? authority : null, mode, web.Requests.Clear));

        Assert.Empty(web.Requests);
    }

    private static void AssertRefused(Exception? error) =>
        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, Assert.IsType<KeyProviderException>(error).Code);

    private async Task<Exception?> ConnectAsync(
        X509Certificate2 certificate, TestAuthority? authority, X509RevocationMode? mode = null, Action? onServerStarted = null)
    {
        var server = (await FakeTransitServer.StartAsync(Ct, certificate)).AddKey(TransitFixture.KeyName);
        onServerStarted?.Invoke();
        string? path = null;
        if (authority is not null)
        {
            path = Path.Combine(_directory.FullName, $"{Guid.NewGuid():N}.crt");
            await File.WriteAllTextAsync(path, authority.Pem, Ct);
        }

        using var retries = new VaultMetrics("keyshift.vault.retries");
        await using var fixture = await TransitFixture.StartAsync(
            Ct,
            x =>
            {
                x.AllowInsecureHttp = false;
                x.CaCertificateFile = path;
                x.CertificateRevocationMode = mode ?? x.CertificateRevocationMode;
            },
            retries.Register,
            server);
        using var key = SecretKey.Generate();
        var error = await Record.ExceptionAsync(() => fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct));
        Assert.Equal(error is null ? 1 : 0, server.Requests.Count);
        Assert.Empty(retries.Measurements);
        return error;
    }
}
