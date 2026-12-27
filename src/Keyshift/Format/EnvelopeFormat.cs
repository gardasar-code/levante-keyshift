using System.Text;
using Levante.Keyshift.Format;

namespace Levante.Keyshift;

/// <summary>Common information about the Wire v1 format.</summary>
public static class EnvelopeFormat
{
    /// <summary>Maximum plaintext length: 16 MiB.</summary>
    public const int MaxPlaintextSize = 16 * 1024 * 1024;

    /// <summary>Maximum envelope length: 17 MiB.</summary>
    public const int MaxEnvelopeSize = 17 * 1024 * 1024;

    /// <summary>Identifier of the AES-256-GCM algorithm with a 128-bit tag.</summary>
    public const int Aes256Gcm = 1;

    /// <summary>Identifier of the ChaCha20-Poly1305 algorithm (RFC 8439): 256-bit key, 128-bit tag.</summary>
    public const int ChaCha20Poly1305 = 2;

    internal const uint FormatVersion = 1;
    internal const int MaxWrappedKeySize = 16384;
    internal const int MaxIdSize = 63;
    internal const int NonceSize = 12;
    internal const int TagSize = 16;
    internal const int CommitmentSize = 32;

    /// <summary>Signature: "KS", major version, reserved.</summary>
    internal static ReadOnlySpan<byte> Prefix => [0x4B, 0x53, 0x01, 0x00];

    /// <summary>
    /// Checks the Wire v1 signature without parsing and without exceptions. Distinguishes an envelope from legacy plaintext.
    /// </summary>
    /// <param name="data">The beginning of the data or the whole data.</param>
    /// <returns><see langword="true"/> if the data starts with the signature. Envelope validity is not checked. <see langword="false"/> does not prove
    /// plaintext: a newer version of the SDK may write another signature.</returns>
    public static bool IsEnvelope(ReadOnlySpan<byte> data) => data.StartsWith(Prefix);

    /// <summary>
    /// Reads the route of an envelope without a KMS call and without a policy, for example to count the records that are still
    /// on the old route during a migration.
    /// </summary>
    /// <param name="envelope">The whole envelope. It is checked as strictly as before decryption.</param>
    /// <returns>The route. It is not authenticated, see <see cref="EnvelopeRoute"/>.</returns>
    /// <exception cref="EnvelopeFormatException">The envelope is invalid, or its version or algorithm is not supported.</exception>
    public static EnvelopeRoute ReadUnverifiedRoute(ReadOnlySpan<byte> envelope)
    {
        var layout = EnvelopeReader.Read(envelope);
        return new EnvelopeRoute(
            Encoding.ASCII.GetString(envelope[layout.ProviderId]),
            Encoding.ASCII.GetString(envelope[layout.KeyId]),
            layout.AlgorithmId);
    }

    /// <summary>
    /// Returns the wrapped data key of an envelope as it is, without a KMS call and without a policy, for example to read the key
    /// version that the KMS has written into it.
    /// </summary>
    /// <param name="envelope">The whole envelope. It is checked as strictly as before decryption.</param>
    /// <returns>A part of <paramref name="envelope"/>, 1–16384 bytes. Its contents depend on the KMS.</returns>
    /// <remarks>
    /// The value is not authenticated: whoever can change the record can change it. Use it for counting and for selecting records, not
    /// to decide that a record is intact. Do not log it: whoever may decrypt in the KMS gets the data key from it.
    /// </remarks>
    /// <exception cref="EnvelopeFormatException">The envelope is invalid, or its version or algorithm is not supported.</exception>
    public static ReadOnlySpan<byte> ReadUnverifiedWrappedKey(ReadOnlySpan<byte> envelope) =>
        envelope[EnvelopeReader.Read(envelope).WrappedKey];

    /// <summary>Whether this version of the SDK knows the algorithm. The platform may still not support it.</summary>
    internal static bool IsKnownAlgorithm(uint algorithmId) => algorithmId is Aes256Gcm or ChaCha20Poly1305;

    /// <summary>Validates a provider or key name: ASCII <c>[a-z][a-z0-9-]{0,62}</c>.</summary>
    internal static bool IsValidId(ReadOnlySpan<byte> id)
    {
        if (id.Length is 0 or > MaxIdSize || !char.IsAsciiLetterLower((char)id[0]))
        {
            return false;
        }

        foreach (var value in id[1..])
        {
            if (!char.IsAsciiLetterLower((char)value) && !char.IsAsciiDigit((char)value) && value != (byte)'-')
            {
                return false;
            }
        }

        return true;
    }

    /// <inheritdoc cref="IsValidId(ReadOnlySpan{byte})"/>
    internal static bool IsValidId(string? id)
    {
        if (id is not { Length: > 0 and <= MaxIdSize })
        {
            return false;
        }

        Span<byte> ascii = stackalloc byte[MaxIdSize];
        return Ascii.FromUtf16(id, ascii, out var written) == System.Buffers.OperationStatus.Done
            && IsValidId(ascii[..written]);
    }
}
