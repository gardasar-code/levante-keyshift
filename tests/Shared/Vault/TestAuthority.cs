using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Tests.Shared.Vault;

/// <summary>Temporary CA of one test.</summary>
internal sealed class TestAuthority : IDisposable
{
    public const string ServerUsage = "1.3.6.1.5.5.7.3.1";
    public const string ClientUsage = "1.3.6.1.5.5.7.3.2";

    private readonly ECDsa _key;
    private readonly X509Certificate2 _certificate;

    public TestAuthority()
    {
        _key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        _certificate = CreateRequest(_key).CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2));
    }

    private TestAuthority(X509Certificate2 certificate, ECDsa key)
    {
        _key = key;
        _certificate = certificate;
    }

    public string Pem => _certificate.ExportCertificatePem();

    public string Thumbprint => _certificate.Thumbprint;

    /// <summary>PKCS #8, for a server that signs the revocation status itself.</summary>
    public byte[] PrivateKey => _key.ExportPkcs8PrivateKey();

    public TestAuthority IssueIntermediate()
    {
        var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issued = CreateRequest(key).Create(
            _certificate, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(8));
        return new TestAuthority(issued.CopyWithPrivateKey(key), key);
    }

    /// <summary>Server certificate for the TLS of the platform.</summary>
    public X509Certificate2 Issue(IPAddress address, string? crl = null, string? issuerUrl = null) =>
        IssuePem(address, crl, issuerUrl).Load();

    public IssuedCertificate IssuePem(
        IPAddress? address = null,
        string? crl = null,
        string? issuerUrl = null,
        string? host = null,
        string usage = ServerUsage,
        bool isRsa = false,
        bool isExpired = false,
        X509KeyUsageFlags? keyUsage = null,
        string? ocsp = null,
        int ecKeySize = 256)
    {
        var now = DateTimeOffset.UtcNow;
        using AsymmetricAlgorithm key = isRsa ? RSA.Create(2048) : ECDsa.Create(GetCurve(ecKeySize));
        var request = key is RSA rsa
            ? new CertificateRequest("CN=keyshift-test", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)
            : new CertificateRequest("CN=keyshift-test", (ECDsa)key, HashAlgorithmName.SHA256);
        if (address is not null || host is not null)
        {
            var names = new SubjectAlternativeNameBuilder();
            if (address is not null)
            {
                names.AddIpAddress(address);
            }

            if (host is not null)
            {
                names.AddDnsName(host);
            }

            request.CertificateExtensions.Add(names.Build());
        }

        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
        request.CertificateExtensions.Add(
            X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_certificate, true, false));
        if (keyUsage is { } flags)
        {
            request.CertificateExtensions.Add(new X509KeyUsageExtension(flags, true));
        }

        if (crl is not null)
        {
            request.CertificateExtensions.Add(CertificateRevocationListBuilder.BuildCrlDistributionPointExtension([crl]));
        }

        if (issuerUrl is not null || ocsp is not null)
        {
            request.CertificateExtensions.Add(new X509AuthorityInformationAccessExtension(
                ocsp is null ? null : [ocsp], issuerUrl is null ? null : [issuerUrl]));
        }

        using var issued = request.Create(
            _certificate.SubjectName,
            X509SignatureGenerator.CreateForECDsa(_key),
            now.AddHours(-2),
            now.AddHours(isExpired ? -1 : 1),
            RandomNumberGenerator.GetBytes(8));
        return new IssuedCertificate(issued.ExportCertificatePem(), key.ExportPkcs8PrivateKey());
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

    private static ECCurve GetCurve(int keySize) => keySize switch
    {
        256 => ECCurve.NamedCurves.nistP256,
        384 => ECCurve.NamedCurves.nistP384,
        521 => ECCurve.NamedCurves.nistP521,
        _ => throw new ArgumentOutOfRangeException(nameof(keySize)),
    };

    private static CertificateRequest CreateRequest(ECDsa key)
    {
        // The name is unique: the platforms cache CRLs by issuer.
        var request = new CertificateRequest($"CN=Keyshift Test CA {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        return request;
    }
}

/// <param name="Pem">Certificate.</param>
/// <param name="PrivateKey">PKCS #8.</param>
internal sealed record IssuedCertificate(string Pem, byte[] PrivateKey)
{
    public string PrivateKeyPem => PemEncoding.WriteString("PRIVATE KEY", PrivateKey);

    public X509Certificate2 Load()
    {
        using var certificate = X509Certificate2.CreateFromPem(Pem, PrivateKeyPem);

        // Windows needs a reload from PFX: SChannel does not accept an ephemeral key.
        return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null);
    }
}
