using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace Levante.Keyshift.Vault;

/// <summary>Client certificate with its private key and the intermediates from the same file.</summary>
internal sealed class ClientCertificate : IDisposable
{
    private readonly X509Certificate2 _certificate;
    private readonly X509Certificate2Collection _chain;
    private readonly byte[] _hash;

    private ClientCertificate(X509Certificate2 certificate, X509Certificate2Collection chain, byte[] hash)
    {
        _certificate = certificate;
        _chain = chain;
        _hash = hash;

        // Offline: the issuer is not downloaded, the server gets exactly what the file contains.
        Context = SslStreamCertificateContext.Create(certificate, chain, offline: true);
    }

    public SslStreamCertificateContext Context { get; }

    /// <summary>Loads the pair unless it is the same as <paramref name="current"/>.</summary>
    /// <returns><see langword="null"/> if the files have not changed.</returns>
    /// <exception cref="CryptographicException">The files do not contain a certificate and its unencrypted key.</exception>
    /// <exception cref="IOException">A file is unavailable.</exception>
    /// <exception cref="UnauthorizedAccessException">There is no permission to read a file.</exception>
    public static ClientCertificate? LoadIfChanged(string certificateFile, string keyFile, ClientCertificate? current)
    {
        var certificatePem = File.ReadAllBytes(certificateFile);
        var keyPem = File.ReadAllBytes(keyFile);
        var keyText = new char[Encoding.UTF8.GetMaxCharCount(keyPem.Length)];
        try
        {
            var hash = GetHash(certificatePem, keyPem);
            if (current is not null && hash.AsSpan().SequenceEqual(current._hash))
            {
                return null;
            }

            var certificateText = Encoding.UTF8.GetString(certificatePem);
            var keyLength = Encoding.UTF8.GetChars(keyPem, keyText);
            return Create(certificateText, keyText.AsSpan(0, keyLength), hash);
        }
        catch (ArgumentException exception)
        {
            // The platform reports a key that does not match the certificate this way.
            throw new CryptographicException("The certificate and the key do not match.", exception);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(keyPem);
            keyText.AsSpan().Clear();
        }
    }

    public void Dispose()
    {
        _certificate.Dispose();
        foreach (var certificate in _chain)
        {
            certificate.Dispose();
        }
    }

    private static ClientCertificate Create(string certificatePem, ReadOnlySpan<char> keyPem, byte[] hash)
    {
        var certificate = X509Certificate2.CreateFromPem(certificatePem, keyPem);
        if (OperatingSystem.IsWindows())
        {
            // SChannel does not accept an ephemeral key. The key container is deleted together with the certificate.
            using var ephemeral = certificate;
            var pfx = ephemeral.Export(X509ContentType.Pfx);
            try
            {
                certificate = X509CertificateLoader.LoadPkcs12(pfx, null);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(pfx);
            }
        }

        var chain = new X509Certificate2Collection();
        chain.ImportFromPem(certificatePem);
        return new ClientCertificate(certificate, chain, hash);
    }

    private static byte[] GetHash(byte[] certificatePem, byte[] keyPem)
    {
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(SHA256.HashData(certificatePem));
        hash.AppendData(SHA256.HashData(keyPem));
        return hash.GetHashAndReset();
    }
}
