using System.Net;
using System.Security.Cryptography;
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
        var (authority, certificate) = CreateChain(IPAddress.Loopback);

        Assert.Null(await ConnectAsync(certificate, authority));
    }

    [Fact]
    public async Task Should_Refuse_Without_Retry_When_Ca_Or_Host_Name_Does_Not_Match()
    {
        var (authority, certificate) = CreateChain(IPAddress.Loopback);
        var (wrongHostAuthority, wrongHost) = CreateChain(IPAddress.Parse("192.0.2.1"));
        var (otherAuthority, _) = CreateChain(IPAddress.Loopback);

        foreach (var (server, ca) in new[] { (certificate, otherAuthority), (certificate, null), (wrongHost, wrongHostAuthority) })
        {
            var error = await ConnectAsync(server, ca);
            Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, Assert.IsType<KeyProviderException>(error).Code);
        }

        Assert.NotNull(authority);
    }

    private static (string Authority, X509Certificate2 Certificate) CreateChain(IPAddress address)
    {
        var now = DateTimeOffset.UtcNow;
        using var authorityKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var authorityRequest = new CertificateRequest("CN=Keyshift Test CA", authorityKey, HashAlgorithmName.SHA256);
        authorityRequest.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        authorityRequest.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var authority = authorityRequest.CreateSelfSigned(now.AddDays(-1), now.AddDays(1));

        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=keyshift-test", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        names.AddIpAddress(address);
        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        using var issued = request.Create(authority, now.AddHours(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(8));
        using var withKey = issued.CopyWithPrivateKey(key);

        // Повторная загрузка из PFX нужна Windows: SChannel не принимает эфемерный ключ.
        return (authority.ExportCertificatePem(), X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null));
    }

    private async Task<Exception?> ConnectAsync(X509Certificate2 certificate, string? authority)
    {
        var server = (await FakeTransitServer.StartAsync(Ct, certificate)).AddKey(TransitFixture.KeyName);
        string? path = null;
        if (authority is not null)
        {
            path = Path.Combine(_directory.FullName, $"{Guid.NewGuid():N}.crt");
            await File.WriteAllTextAsync(path, authority, Ct);
        }

        await using var fixture = await TransitFixture.StartAsync(
            Ct,
            x =>
            {
                x.AllowInsecureHttp = false;
                x.CaCertificateFile = path;
            },
            server: server);
        using var key = SecretKey.Generate();
        var error = await Record.ExceptionAsync(() => fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct));
        Assert.Equal(error is null ? 1 : 0, server.Requests.Count);
        return error;
    }
}
