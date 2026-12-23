using System.Globalization;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Org.BouncyCastle.Crypto.Prng;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using CertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Levante.Keyshift.Vault.StrictTls;

/// <summary>
/// Handshake settings of one connection: TLS 1.3 and one group. Bouncy Castle runs the protocol, .NET checks the server
/// certificate and signs with the client key.
/// </summary>
/// <param name="host">Host from the options.</param>
/// <param name="options">Chain policy and client certificate.</param>
internal sealed class StrictTlsClient(string host, SslClientAuthenticationOptions options)
    : AbstractTlsClient(new BcTlsCrypto(new SecureRandom(new CryptoApiRandomGenerator())))
{
    /// <summary>ECDSA and RSA-PSS. .NET checks the chain, so there are no algorithms that it does not know.</summary>
    private static readonly int[] SignatureSchemes =
    [
        SignatureScheme.ecdsa_secp256r1_sha256,
        SignatureScheme.ecdsa_secp384r1_sha384,
        SignatureScheme.ecdsa_secp521r1_sha512,
        SignatureScheme.rsa_pss_rsae_sha256,
        SignatureScheme.rsa_pss_rsae_sha384,
        SignatureScheme.rsa_pss_rsae_sha512,
        SignatureScheme.rsa_pss_pss_sha256,
        SignatureScheme.rsa_pss_pss_sha384,
        SignatureScheme.rsa_pss_pss_sha512,
    ];

    /// <summary>TLS 1.3 allows PKCS #1 only in certificates (RFC 8446, section 4.2.3), and many CAs still use it.</summary>
    private static readonly int[] CertificateSignatureSchemes =
    [
        .. SignatureSchemes,
        SignatureScheme.rsa_pkcs1_sha256,
        SignatureScheme.rsa_pkcs1_sha384,
        SignatureScheme.rsa_pkcs1_sha512,
    ];

    private readonly string _host = host.TrimEnd('.');

    private SslStreamCertificateContext? ClientCertificate => options.ClientCertificateContext;

    /// <summary>Checks the result of the handshake once more, independently of what the client offered.</summary>
    /// <exception cref="TlsFatalAlert">The version or the group is not the required one.</exception>
    public static void CheckNegotiated(ProtocolVersion version, int group)
    {
        if (!ProtocolVersion.TLSv13.Equals(version) || group != NamedGroup.X25519MLKEM768)
        {
            throw new TlsFatalAlert(AlertDescription.illegal_parameter, "The connection does not use the required group.");
        }
    }

    public override void NotifyHandshakeComplete()
    {
        base.NotifyHandshakeComplete();
        var parameters = m_context.SecurityParameters;
        CheckNegotiated(parameters.NegotiatedVersion, parameters.NegotiatedGroup);
    }

    public override TlsAuthentication GetAuthentication() => new Authentication(this);

    /// <summary>As with the platform TLS, a missing close_notify is not an error: HTTP knows the response length.</summary>
    public override bool RequiresCloseNotify() => false;

    protected override ProtocolVersion[] GetSupportedVersions() => ProtocolVersion.TLSv13.Only();

    protected override int[] GetSupportedCipherSuites() =>
    [
        CipherSuite.TLS_AES_256_GCM_SHA384,
        CipherSuite.TLS_AES_128_GCM_SHA256,
        CipherSuite.TLS_CHACHA20_POLY1305_SHA256,
    ];

    /// <summary>With one group, its key share is in the first ClientHello.</summary>
    protected override IList<int> GetSupportedGroups(IList<int> namedGroupRoles) => [NamedGroup.X25519MLKEM768];

    protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithms() => Convert(SignatureSchemes);

    protected override IList<SignatureAndHashAlgorithm> GetSupportedSignatureAlgorithmsCert() =>
        Convert(CertificateSignatureSchemes);

    protected override IList<ProtocolName> GetProtocolNames() => [ProtocolName.Http_1_1];

    /// <summary>.NET cannot check a stapled response with a public API, so the client does not ask for it.</summary>
    protected override CertificateStatusRequest GetCertificateStatusRequest() => null!;

    protected override IList<ServerName> GetSniServerNames() => Uri.CheckHostName(_host) == UriHostNameType.Dns
        ? [new ServerName(NameType.host_name, Encoding.ASCII.GetBytes(_host))]
        : null!;

    private static SignatureAndHashAlgorithm[] Convert(int[] schemes) =>
        [.. schemes.Select(SignatureScheme.GetSignatureAndHashAlgorithm)];

    /// <summary>The same checks as in <see cref="SslStream"/>: chain, server purpose, revocation by policy and name.</summary>
    private void CheckServerCertificate(Certificate received)
    {
        if (received.IsEmpty)
        {
            throw new TlsFatalAlert(AlertDescription.bad_certificate);
        }

        var certificates = new X509Certificate2Collection();
        using var chain = new X509Chain();
        try
        {
            foreach (var item in received.GetCertificateList())
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(item.GetEncoded()));
            }

            var policy = options.CertificateChainPolicy!.Clone();
            policy.ApplicationPolicy.Add(new Oid("1.3.6.1.5.5.7.3.1"));
            policy.ExtraStore.AddRange(certificates);
            chain.ChainPolicy = policy;
            if (!chain.Build(certificates[0]))
            {
                // Only flags: the texts of the platform can hold names from the certificate.
                var status = chain.ChainStatus.Aggregate(X509ChainStatusFlags.NoError, static (x, y) => x | y.Status);
                throw new TlsFatalAlert(
                    AlertDescription.bad_certificate,
                    string.Create(CultureInfo.InvariantCulture, $"The server certificate is not valid: {status}."));
            }

            if (!MatchesHost(certificates[0]))
            {
                throw new TlsFatalAlert(AlertDescription.bad_certificate, "The server certificate is issued for another host.");
            }
        }
        finally
        {
            foreach (var element in chain.ChainElements)
            {
                element.Certificate.Dispose();
            }

            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private bool MatchesHost(X509Certificate2 certificate)
    {
        try
        {
            return certificate.MatchesHostname(_host);
        }
        catch (ArgumentException)
        {
            // Not a name that a certificate can hold.
            return false;
        }
    }

    private sealed class Authentication(StrictTlsClient client) : TlsAuthentication
    {
        public void NotifyServerCertificate(TlsServerCertificate serverCertificate) =>
            client.CheckServerCertificate(serverCertificate.Certificate);

        public TlsCredentials GetClientCredentials(CertificateRequest certificateRequest) =>
            client.ClientCertificate is { } context
                ? ClientSigner.Create((BcTlsCrypto)client.Crypto, context, certificateRequest)
                : null!;
    }
}
