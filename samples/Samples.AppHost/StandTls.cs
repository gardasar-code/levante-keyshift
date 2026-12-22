using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Samples.AppHost;

/// <summary>
/// CA for the lifetime of the stand run and server certificates. Private keys stay in memory and go only into the containers.
/// Only the public CA certificate is written to disk: applications specify it in <c>CaCertificateFile</c>.
/// </summary>
internal sealed class StandTls
{
    private const string ServerUsage = "1.3.6.1.5.5.7.3.1";
    private const string ClientUsage = "1.3.6.1.5.5.7.3.2";

    private readonly X509Certificate2 _authority;

    private StandTls(X509Certificate2 authority, string caCertificateFile)
    {
        _authority = authority;
        CaCertificateFile = caCertificateFile;
    }

    /// <summary>PEM file with the stand CA certificate.</summary>
    public string CaCertificateFile { get; }

    public string CaCertificatePem => _authority.ExportCertificatePem();

    /// <summary>Creates the CA and writes its certificate to <paramref name="directory"/>.</summary>
    public static StandTls Create(string directory)
    {
        var now = DateTimeOffset.UtcNow;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Keyshift Stand CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        // Starts before the expired certificate: an issued certificate cannot be older than the CA.
        var authority = request.CreateSelfSigned(now.AddDays(-3), now.AddDays(2));

        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, "ca.crt");
        File.WriteAllText(file, authority.ExportCertificatePem());
        return new StandTls(authority, file);
    }

    /// <summary>Valid certificate for the names the host and neighboring containers use to reach the server.</summary>
    public PemPair IssueValid(string containerName) =>
        Issue(TimeSpan.FromMinutes(-5), TimeSpan.FromDays(1), ServerUsage, "localhost", containerName);

    /// <summary>Expired certificate for the same names.</summary>
    public PemPair IssueExpired(string containerName) =>
        Issue(TimeSpan.FromDays(-2), TimeSpan.FromDays(-1), ServerUsage, "localhost", containerName);

    /// <summary>Valid certificate for a name that is not in the server address.</summary>
    public PemPair IssueForOtherName() => Issue(TimeSpan.FromMinutes(-5), TimeSpan.FromDays(1), ServerUsage, "keyshift.invalid");

    /// <summary>Valid client certificate.</summary>
    public PemPair IssueClient() => Issue(TimeSpan.FromMinutes(-5), TimeSpan.FromDays(1), ClientUsage, "keyshift-client");

    private PemPair Issue(TimeSpan notBefore, TimeSpan notAfter, string usage, params string[] dnsNames)
    {
        var now = DateTimeOffset.UtcNow;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={dnsNames[0]}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames)
        {
            names.AddDnsName(name);
        }

        // Only localhost certificates have addresses: a certificate for a different name must not have them.
        if (dnsNames[0] == "localhost")
        {
            names.AddIpAddress(IPAddress.Loopback);
            names.AddIpAddress(IPAddress.IPv6Loopback);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_authority, true, false));
        using var issued = request.Create(
            _authority, now.Add(notBefore), now.Add(notAfter), RandomNumberGenerator.GetBytes(16));
        return new PemPair(issued.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }
}

/// <summary>Certificate and private key in PEM.</summary>
internal sealed record PemPair(string Certificate, string PrivateKey)
{
    /// <summary>The key must not get into a log or an exception through the automatic <c>ToString</c>.</summary>
    public override string ToString() => nameof(PemPair);
}
