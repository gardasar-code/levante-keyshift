using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using CertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>Client certificate: presenting it to the server and replacing the files without a restart.</summary>
public sealed class ClientCertificateTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");
    private readonly TestAuthority _authority = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string CertificateFile => Path.Combine(_directory.FullName, "tls.crt");

    private string KeyFile => Path.Combine(_directory.FullName, "tls.key");

    public void Dispose()
    {
        _authority.Dispose();
        _directory.Delete(recursive: true);
    }

    [Theory]
    [InlineData(false, 256)]
    [InlineData(false, 384)]
    [InlineData(false, 521)]
    [InlineData(true, 0)]
    public async Task Should_Present_Certificate_When_Files_Are_Configured(bool isRsa, int ecKeySize)
    {
        var thumbprint = Write(_authority, isRsa: isRsa, ecKeySize: ecKeySize);
        await using var stand = await StartAsync();

        await stand.WrapAsync(Ct);

        Assert.Equal([thumbprint], Assert.Single(stand.Tls.ClientCertificates));
    }

    [Fact]
    public async Task Should_Send_Intermediates_When_File_Contains_Them()
    {
        using var intermediate = _authority.IssueIntermediate();
        var thumbprint = Write(intermediate, intermediate.Pem);
        await using var stand = await StartAsync();

        await stand.WrapAsync(Ct);

        Assert.Equal([thumbprint, intermediate.Thumbprint], Assert.Single(stand.Tls.ClientCertificates));
    }

    /// <summary>In TLS 1.3 the server refuses the client after the client has finished its handshake.</summary>
    [Fact]
    public async Task Should_Send_No_Request_When_Server_Requires_Certificate_And_It_Is_Not_Configured()
    {
        await using var stand = await StartAsync(
            static x => (x.ClientCertificateFile, x.ClientCertificateKeyFile) = (null, null));

        await StrictStand.AssertRefusedAsync(stand.Provider, Ct);

        Assert.Empty(stand.Transit.Requests);

        // In TLS 1.3 the server refuses after the handshake. Its alert may be lost in a reset of the connection, and a reset is retried.
        Assert.InRange(stand.Tls.Connections, 1, 3);
    }

    [Fact]
    public async Task Should_Present_New_Certificate_When_Files_Are_Replaced()
    {
        var first = Write(_authority);
        await using var stand = await StartAsync();
        await stand.WrapAsync(Ct);
        await stand.WrapAsync(Ct);

        var second = Write(_authority);
        await stand.WrapAsync(Ct);

        Assert.Equal([first, second], stand.Tls.ClientCertificates.Select(static x => x[0]));
        Assert.Equal(3, stand.Transit.Requests.Count);
        await StrictStand.WaitAsync(() => stand.Tls.OpenConnections == 1, Ct);
    }

    [Theory]
    [InlineData(SignatureScheme.rsa_pss_rsae_sha256, "SHA256")]
    [InlineData(SignatureScheme.rsa_pss_rsae_sha384, "SHA384")]
    [InlineData(SignatureScheme.rsa_pss_rsae_sha512, "SHA512")]
    public void Should_Sign_With_Hash_Of_Accepted_Scheme_When_Key_Is_Rsa(int scheme, string hash)
    {
        using var certificate = _authority.IssuePem(usage: TestAuthority.ClientUsage, isRsa: true).Load();
        using var key = certificate.GetRSAPublicKey()!;
        var name = new HashAlgorithmName(hash);
        var digest = CryptographicOperations.HashData(name, "handshake"u8);

        var signer = CreateSigner(certificate, scheme);

        Assert.Equal(scheme, SignatureScheme.From(signer.SignatureAndHashAlgorithm));
        Assert.True(key.VerifyHash(digest, signer.GenerateRawSignature(digest), name, RSASignaturePadding.Pss));
    }

    [Fact]
    public void Should_Refuse_When_Server_Does_Not_Accept_Algorithm_Of_Key()
    {
        using var certificate = _authority.IssuePem(usage: TestAuthority.ClientUsage, isRsa: true).Load();

        var alert = Assert.Throws<TlsFatalAlert>(() => CreateSigner(certificate, SignatureScheme.ecdsa_secp256r1_sha256));

        Assert.Equal(AlertDescription.handshake_failure, alert.AlertDescription);
    }

    /// <param name="certificate">Certificate with a private key.</param>
    /// <param name="scheme">The only signature scheme that the server accepts.</param>
    private static ClientSigner CreateSigner(X509Certificate2 certificate, int scheme) => ClientSigner.Create(
        new BcTlsCrypto(),
        SslStreamCertificateContext.Create(certificate, additionalCertificates: null, offline: true),
        new CertificateRequest([], [SignatureScheme.GetSignatureAndHashAlgorithm(scheme)], null, null));

    private async Task<StrictStand> StartAsync(Action<VaultTransitOptions>? configure = null) => await StrictStand.StartAsync(
        Ct,
        x =>
        {
            x.ClientCertificateFile = CertificateFile;
            x.ClientCertificateKeyFile = KeyFile;
            x.TokenRefreshInterval = TimeSpan.Zero;
            configure?.Invoke(x);
        },
        requiresClientCertificate: true,
        authority: _authority);

    /// <summary>Writes a new certificate and its key.</summary>
    /// <returns>Thumbprint of the certificate.</returns>
    private string Write(TestAuthority issuer, string? chain = null, bool isRsa = false, int ecKeySize = 256)
    {
        var issued = issuer.IssuePem(usage: TestAuthority.ClientUsage, isRsa: isRsa, ecKeySize: ecKeySize);
        File.WriteAllText(CertificateFile, $"{issued.Pem}\n{chain}");
        File.WriteAllText(KeyFile, issued.PrivateKeyPem);
        using var certificate = X509Certificate2.CreateFromPem(issued.Pem);
        return certificate.Thumbprint;
    }
}
