using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using CertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Levante.Keyshift.Vault.StrictTls;

/// <summary>Client certificate. .NET makes the signature, so the private key never leaves its object.</summary>
internal sealed class ClientSigner : TlsCredentialedSigner
{
    private const string RsaPssOid = "1.2.840.113549.1.1.10";

    private readonly X509Certificate2 _certificate;
    private readonly int _scheme;

    private ClientSigner(X509Certificate2 certificate, int scheme, Certificate message)
    {
        _certificate = certificate;
        _scheme = scheme;
        Certificate = message;
    }

    public Certificate Certificate { get; }

    public SignatureAndHashAlgorithm SignatureAndHashAlgorithm => SignatureScheme.GetSignatureAndHashAlgorithm(_scheme);

    /// <exception cref="TlsFatalAlert">The server accepts no signature that this key can make.</exception>
    public static ClientSigner Create(BcTlsCrypto crypto, SslStreamCertificateContext context, CertificateRequest request)
    {
        var accepted = request.SupportedSignatureAlgorithms.Select(SignatureScheme.From).ToHashSet();
        var scheme = GetSchemes(context.TargetCertificate).FirstOrDefault(accepted.Contains);
        if (scheme == 0)
        {
            throw new TlsFatalAlert(
                AlertDescription.handshake_failure, "The server does not accept the algorithm of the client certificate.");
        }

        CertificateEntry[] entries =
        [
            .. context.IntermediateCertificates.Prepend(context.TargetCertificate)
                .Select(x => new CertificateEntry(crypto.CreateCertificate(x.RawData), null)),
        ];
        return new ClientSigner(
            context.TargetCertificate, scheme, new Certificate(request.GetCertificateRequestContext(), entries));
    }

    /// <summary>Without a stream signer, the library calls <see cref="GenerateRawSignature"/> with the hash.</summary>
    public TlsStreamSigner GetStreamSigner() => null!;

    public byte[] GenerateRawSignature(byte[] hash)
    {
        using var ecdsa = _certificate.GetECDsaPrivateKey();
        if (ecdsa is not null)
        {
            return ecdsa.SignHash(hash, DSASignatureFormat.Rfc3279DerSequence);
        }

        using var rsa = _certificate.GetRSAPrivateKey()!;
        var algorithm = _scheme switch
        {
            SignatureScheme.rsa_pss_rsae_sha256 or SignatureScheme.rsa_pss_pss_sha256 => HashAlgorithmName.SHA256,
            SignatureScheme.rsa_pss_rsae_sha384 or SignatureScheme.rsa_pss_pss_sha384 => HashAlgorithmName.SHA384,
            _ => HashAlgorithmName.SHA512,
        };
        return rsa.SignHash(hash, algorithm, RSASignaturePadding.Pss);
    }

    /// <summary>In TLS 1.3 the curve of the key defines the hash, and an RSA key of the PSS type has its own schemes.</summary>
    private static int[] GetSchemes(X509Certificate2 certificate)
    {
        using var ecdsa = certificate.GetECDsaPublicKey();
        if (ecdsa is not null)
        {
            return ecdsa.KeySize switch
            {
                256 => [SignatureScheme.ecdsa_secp256r1_sha256],
                384 => [SignatureScheme.ecdsa_secp384r1_sha384],
                521 => [SignatureScheme.ecdsa_secp521r1_sha512],
                _ => [],
            };
        }

        using var rsa = certificate.GetRSAPublicKey();
        if (rsa is null)
        {
            return [];
        }

        return certificate.PublicKey.Oid.Value == RsaPssOid
            ? [SignatureScheme.rsa_pss_pss_sha256, SignatureScheme.rsa_pss_pss_sha384, SignatureScheme.rsa_pss_pss_sha512]
            : [SignatureScheme.rsa_pss_rsae_sha256, SignatureScheme.rsa_pss_rsae_sha384, SignatureScheme.rsa_pss_rsae_sha512];
    }
}
