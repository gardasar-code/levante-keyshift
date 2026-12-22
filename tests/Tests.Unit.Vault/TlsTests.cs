using System.Collections.Concurrent;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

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

        await using var fixture = await TransitFixture.StartAsync(
            Ct,
            x =>
            {
                x.AllowInsecureHttp = false;
                x.CaCertificateFile = path;
                x.CertificateRevocationMode = mode ?? x.CertificateRevocationMode;
            },
            server: server);
        using var key = SecretKey.Generate();
        var error = await Record.ExceptionAsync(() => fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct));
        Assert.Equal(error is null ? 1 : 0, server.Requests.Count);
        return error;
    }

    private sealed class TestAuthority : IDisposable
    {
        private readonly ECDsa _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        private readonly X509Certificate2 _certificate;

        public TestAuthority()
        {
            // The name is unique: the platforms cache CRLs by issuer.
            var request = new CertificateRequest($"CN=Keyshift Test CA {Guid.NewGuid():N}", _key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(
                new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
            request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
            _certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));
        }

        public string Pem => _certificate.ExportCertificatePem();

        public X509Certificate2 Issue(IPAddress address, string? crl = null, string? issuerUrl = null)
        {
            var now = DateTimeOffset.UtcNow;
            using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = new CertificateRequest("CN=keyshift-test", key, HashAlgorithmName.SHA256);
            var names = new SubjectAlternativeNameBuilder();
            names.AddIpAddress(address);
            request.CertificateExtensions.Add(names.Build());
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
            request.CertificateExtensions.Add(
                X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_certificate, true, false));
            if (crl is not null)
            {
                request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crl]));
            }

            if (issuerUrl is not null)
            {
                request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(null, [issuerUrl]));
            }

            using var issued = request.Create(_certificate, now.AddHours(-1), now.AddHours(1), RandomNumberGenerator.GetBytes(8));
            using var withKey = issued.CopyWithPrivateKey(key);

            // Windows needs a reload from PFX: SChannel does not accept an ephemeral key.
            return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
        }

        public byte[] CreateCrl(params X509Certificate2[] revoked)
        {
            var builder = new CertificateRevocationListBuilder();
            foreach (var certificate in revoked)
            {
                builder.AddEntry(certificate, DateTimeOffset.UtcNow.AddMinutes(-1));
            }

            return builder.Build(
                _certificate,
                BigInteger.One,
                DateTimeOffset.UtcNow.AddHours(1),
                HashAlgorithmName.SHA256,
                thisUpdate: DateTimeOffset.UtcNow.AddHours(-1));
        }

        public void Dispose()
        {
            _certificate.Dispose();
            _key.Dispose();
        }
    }

    /// <summary>Records requests to the addresses written in a certificate.</summary>
    private sealed class UrlServer : IAsyncDisposable
    {
        private readonly WebApplication _app;

        private UrlServer(WebApplication app) => _app = app;

        public byte[] Content { get; set; } = [];

        public ConcurrentQueue<string> Requests { get; } = new();

        public static async Task<UrlServer> StartAsync(CancellationToken ct)
        {
            var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
            builder.WebHost.UseKestrelCore().ConfigureKestrel(static x => x.Listen(IPAddress.Loopback, 0));
            var app = builder.Build();
            var server = new UrlServer(app);
            app.Run(async context =>
            {
                server.Requests.Enqueue(context.Request.Path);
                context.Response.ContentType = "application/pkix-crl";
                context.Response.ContentLength = server.Content.Length;
                await context.Response.Body.WriteAsync(server.Content, context.RequestAborted);
            });
            await app.StartAsync(ct);
            return server;
        }

        public string GetUrl(string file) => $"{_app.Urls.Single()}/{file}";

        public ValueTask DisposeAsync() => _app.DisposeAsync();
    }
}
