using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Samples.AppHost;

/// <summary>
/// CA на время запуска стенда и сертификаты серверов. Закрытые ключи остаются в памяти и попадают только в контейнеры.
/// На диск записывается лишь открытый сертификат CA: его указывают приложения в <c>CaCertificateFile</c>.
/// </summary>
internal sealed class StandTls
{
    private readonly X509Certificate2 _authority;

    private StandTls(X509Certificate2 authority, string caCertificateFile)
    {
        _authority = authority;
        CaCertificateFile = caCertificateFile;
    }

    /// <summary>PEM-файл с сертификатом CA стенда.</summary>
    public string CaCertificateFile { get; }

    public string CaCertificatePem => _authority.ExportCertificatePem();

    /// <summary>Создаёт CA и записывает его сертификат в <paramref name="directory"/>.</summary>
    public static StandTls Create(string directory)
    {
        var now = DateTimeOffset.UtcNow;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest("CN=Keyshift Stand CA", key, HashAlgorithmName.SHA256);
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
        request.CertificateExtensions.Add(
            new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));
        // Начало раньше просроченного сертификата: выданный сертификат не может быть старше CA.
        var authority = request.CreateSelfSigned(now.AddDays(-3), now.AddDays(2));

        Directory.CreateDirectory(directory);
        var file = Path.Combine(directory, "ca.crt");
        File.WriteAllText(file, authority.ExportCertificatePem());
        return new StandTls(authority, file);
    }

    /// <summary>Действующий сертификат на имена, по которым к серверу обращаются хост и соседние контейнеры.</summary>
    public PemPair IssueValid(string containerName) =>
        Issue(TimeSpan.FromMinutes(-5), TimeSpan.FromDays(1), "localhost", containerName);

    /// <summary>Сертификат с истёкшим сроком на те же имена.</summary>
    public PemPair IssueExpired(string containerName) =>
        Issue(TimeSpan.FromDays(-2), TimeSpan.FromDays(-1), "localhost", containerName);

    /// <summary>Действующий сертификат на имя, которого нет в адресе сервера.</summary>
    public PemPair IssueForOtherName() => Issue(TimeSpan.FromMinutes(-5), TimeSpan.FromDays(1), "keyshift.invalid");

    private PemPair Issue(TimeSpan notBefore, TimeSpan notAfter, params string[] dnsNames)
    {
        var now = DateTimeOffset.UtcNow;
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var request = new CertificateRequest($"CN={dnsNames[0]}", key, HashAlgorithmName.SHA256);
        var names = new SubjectAlternativeNameBuilder();
        foreach (var name in dnsNames)
        {
            names.AddDnsName(name);
        }

        // Адреса только у сертификатов на localhost: у сертификата на чужое имя их быть не должно.
        if (dnsNames[0] == "localhost")
        {
            names.AddIpAddress(IPAddress.Loopback);
            names.AddIpAddress(IPAddress.IPv6Loopback);
        }

        request.CertificateExtensions.Add(names.Build());
        request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid("1.3.6.1.5.5.7.3.1")], false));
        request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(_authority, true, false));
        using var issued = request.Create(
            _authority, now.Add(notBefore), now.Add(notAfter), RandomNumberGenerator.GetBytes(16));
        return new PemPair(issued.ExportCertificatePem(), key.ExportPkcs8PrivateKeyPem());
    }
}

/// <summary>Сертификат и закрытый ключ в PEM.</summary>
internal sealed record PemPair(string Certificate, string PrivateKey)
{
    /// <summary>Ключ не должен попасть в журнал или исключение через автоматический <c>ToString</c>.</summary>
    public override string ToString() => nameof(PemPair);
}
