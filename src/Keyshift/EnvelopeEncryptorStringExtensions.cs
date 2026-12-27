using System.Security.Cryptography;
using System.Text;

namespace Levante.Keyshift;

/// <summary>Encrypts and decrypts strings as UTF-8.</summary>
/// <remarks>
/// A string cannot be cleared: it stays in memory until garbage collection, and maybe longer. For keys, passwords and other
/// secrets use the methods with bytes and <see cref="SensitiveBuffer"/>.
/// </remarks>
public static class EnvelopeEncryptorStringExtensions
{
    /// <summary>The default encoding replaces what it cannot convert, so damaged data would be saved without an error.</summary>
    private static readonly UTF8Encoding Utf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    /// <summary>
    /// Encrypts a string and returns a new envelope. It is the same as encrypting the UTF-8 bytes of the string, so
    /// <see cref="IEnvelopeEncryptor.DecryptAsync"/> can read it too.
    /// </summary>
    /// <param name="encryptor">Encryptor.</param>
    /// <param name="text">String. An empty one is encrypted too. The size limit applies to its length in UTF-8 bytes.</param>
    /// <param name="context">Trusted context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Opaque envelope for storage.</returns>
    /// <remarks>The temporary UTF-8 copy is zeroed, the string itself is not.</remarks>
    /// <exception cref="KeyshiftException">The operation was rejected by the policy or the KMS.</exception>
    /// <exception cref="ArgumentException">
    /// The string has an unpaired surrogate (<c>LKS5106</c>), or the context was not created by its factory.
    /// </exception>
    public static async Task<byte[]> EncryptStringAsync(
        this IEnvelopeEncryptor encryptor, string text, EncryptionContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(encryptor);
        ArgumentNullException.ThrowIfNull(text);

        var plaintext = Encode(text, nameof(text));
        try
        {
            return await encryptor.EncryptAsync(plaintext, context, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }

    /// <summary>
    /// Verifies and decrypts an envelope with a string. It also reads what <see cref="IEnvelopeEncryptor"/> encrypted from UTF-8
    /// bytes.
    /// </summary>
    /// <param name="encryptor">Encryptor.</param>
    /// <param name="envelope">Envelope.</param>
    /// <param name="context">The same context as used for writing.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>String. It cannot be cleared.</returns>
    /// <exception cref="KeyshiftException">The envelope, context, or route failed validation, or the KMS refused.</exception>
    /// <exception cref="ArgumentException">
    /// The decrypted data is not UTF-8 (<c>LKS5106</c>), or the context was not created by its factory.
    /// </exception>
    public static async Task<string> DecryptStringAsync(
        this IEnvelopeEncryptor encryptor,
        ReadOnlyMemory<byte> envelope,
        EncryptionContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(encryptor);

        using var plaintext = await encryptor.DecryptAsync(envelope, context, cancellationToken).ConfigureAwait(false);
        try
        {
            return Utf8.GetString(plaintext.Span);
        }
        catch (DecoderFallbackException)
        {
            // The original exception holds bytes of the data, so it is not passed on.
            throw new ArgumentException("LKS5106: the decrypted data is not valid UTF-8.", nameof(envelope));
        }
    }

    /// <summary>Strict UTF-8 of a string. The caller zeroes the result.</summary>
    internal static byte[] Encode(string text, string parameterName)
    {
        try
        {
            // The first pass checks the whole string, so the second one cannot fail and leave a partly filled array.
            var size = Utf8.GetByteCount(text);
            if (size > EnvelopeFormat.MaxPlaintextSize)
            {
                // The core would refuse it too, but only after a copy of the whole string.
                throw new KeyshiftPolicyException("data size exceeds the policy limit.");
            }

            var plaintext = new byte[size];
            Utf8.GetBytes(text, plaintext);
            return plaintext;
        }
        catch (EncoderFallbackException)
        {
            // The original exception holds a character of the data, so it is not passed on.
            throw new ArgumentException("LKS5106: the string has an unpaired surrogate.", parameterName);
        }
    }
}
