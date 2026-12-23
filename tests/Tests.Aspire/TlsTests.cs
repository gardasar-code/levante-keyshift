using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>TLS between the SDK and real servers. Every rejection happens before the token and data are sent.</summary>
public sealed class TlsTests(StandFixture stand) : IDisposable
{
    private static readonly byte[] Plaintext = [1, 2, 3];

    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-tls-");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _directory.Delete(recursive: true);

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Write_And_Read_When_Server_Certificate_Is_Issued_By_Configured_Ca(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(("kms", role.Configure));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Ca_Is_Not_Configured(string server)
    {
        // Without CaCertificateFile the system store applies, and it does not contain the stand CA.
        await AssertRefusedAsync(server, static x => x.CaCertificateFile = null);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Server_Certificate_Is_Issued_By_Other_Ca(string server)
    {
        var otherCa = Path.Combine(_directory.FullName, "other-ca.crt");
        await File.WriteAllTextAsync(otherCa, CreateOtherAuthorityPem(), Ct);

        await AssertRefusedAsync(server, x => x.CaCertificateFile = otherCa);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Revocation_Status_Is_Unknown(string server)
    {
        // The stand CA publishes neither CRL nor OCSP.
        await AssertRefusedAsync(server, static x => x.CertificateRevocationMode = X509RevocationMode.Online);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Server_Certificate_Has_Expired(string server)
    {
        await AssertRefusedAsync(
            server, x => x.Address = stand.GetAddress(server, TransitServerResource.ExpiredEndpointName));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Server_Certificate_Is_Issued_For_Other_Name(string server)
    {
        await AssertRefusedAsync(
            server, x => x.Address = stand.GetAddress(server, TransitServerResource.OtherNameEndpointName));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Https_Address_Points_To_Plain_Http_Listener(string server)
    {
        var plain = stand.GetAddress(server, TransitServerResource.EndpointName);

        await AssertRefusedAsync(server, x => x.Address = new UriBuilder(plain) { Scheme = Uri.UriSchemeHttps }.Uri);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Write_And_Read_When_Server_Requires_Client_Certificate(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(("kms", options =>
        {
            role.Configure(options);
            UseClientCertificate(options, server, stand.GetTls(server));
        }
        ));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Required_Client_Certificate_Is_Not_Configured(string server)
    {
        await AssertRefusedAsync(
            server, x => x.Address = stand.GetAddress(server, TransitServerResource.ClientCertificateEndpointName));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_When_Client_Certificate_Is_Issued_By_Other_Ca(string server)
    {
        var otherTls = StandTls.Create(Path.Combine(_directory.FullName, "other"));

        await AssertRefusedAsync(server, x => UseClientCertificate(x, server, otherTls));
    }

    /// <summary>Vault and OpenBao are written in Go, whose TLS has the hybrid group.</summary>
    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Write_And_Read_When_Hybrid_Group_Is_Required(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(VaultTlsMode.RequireX25519MLKEM768, ("kms", role.Configure));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Write_And_Read_When_Hybrid_Group_And_Client_Certificate_Are_Required(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(VaultTlsMode.RequireX25519MLKEM768, ("kms", options =>
        {
            role.Configure(options);
            UseClientCertificate(options, server, stand.GetTls(server));
        }
        ));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Refuse_Other_Name_When_Hybrid_Group_Is_Required(string server)
    {
        await AssertRefusedAsync(
            server,
            x => x.Address = stand.GetAddress(server, TransitServerResource.OtherNameEndpointName),
            VaultTlsMode.RequireX25519MLKEM768);
    }

    private void UseClientCertificate(VaultTransitOptions options, string server, StandTls tls)
    {
        var client = tls.IssueClient();
        options.Address = stand.GetAddress(server, TransitServerResource.ClientCertificateEndpointName);
        options.ClientCertificateFile = Path.Combine(_directory.FullName, "client.crt");
        options.ClientCertificateKeyFile = Path.Combine(_directory.FullName, "client.key");
        File.WriteAllText(options.ClientCertificateFile, client.Certificate);
        File.WriteAllText(options.ClientCertificateKeyFile, client.PrivateKey);
    }

    private async Task AssertRefusedAsync(
        string server, Action<VaultTransitOptions> change, VaultTlsMode tlsMode = VaultTlsMode.SystemDefault)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(tlsMode, ("kms", x =>
        {
            role.Configure(x);
            change(x);
        }
        ));

        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
    }

    private static string CreateOtherAuthorityPem()
    {
        var now = DateTimeOffset.UtcNow;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Keyshift Stand CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
        using var authority = request.CreateSelfSigned(now.AddMinutes(-5), now.AddDays(1));

        // The name matches the stand CA: trust must be based on the key, not on the issuer name.
        return authority.ExportCertificatePem();
    }
}
