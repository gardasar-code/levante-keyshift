using System.Buffers;

namespace Levante.Keyshift;

/// <summary>Encrypts data with a fresh key and protects that key in the KMS selected by the policy.</summary>
/// <remarks>The instance is thread-safe. Each operation makes one KMS call.</remarks>
public interface IEnvelopeEncryptor
{
    /// <summary>Encrypts data and returns a new envelope.</summary>
    /// <param name="plaintext">Data. Must not change until the operation completes.</param>
    /// <param name="context">Trusted context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Opaque envelope for storage.</returns>
    /// <exception cref="KeyshiftException">The operation was rejected by the policy or the KMS.</exception>
    Task<byte[]> EncryptAsync(
        ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>Encrypts data directly into the caller's buffer.</summary>
    /// <param name="plaintext">Data. Must not change until the operation completes.</param>
    /// <param name="context">Trusted context.</param>
    /// <param name="destination">Destination. Nothing is written to it on failure.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="KeyshiftException">The operation was rejected by the policy or the KMS.</exception>
    Task<int> EncryptAsync(
        ReadOnlyMemory<byte> plaintext,
        EncryptionContext context,
        IBufferWriter<byte> destination,
        CancellationToken cancellationToken = default);

    /// <summary>Verifies and decrypts an envelope.</summary>
    /// <param name="envelope">Envelope.</param>
    /// <param name="context">The same context as used for writing.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Data. The caller must dispose the buffer.</returns>
    /// <exception cref="KeyshiftException">The envelope, context, or route failed validation, or the KMS refused.</exception>
    Task<SensitiveBuffer> DecryptAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>Gets the upper bound of the envelope size for any route and wrapped key.</summary>
    /// <param name="plaintextLength">Data length, from 0 to <see cref="EnvelopeFormat.MaxPlaintextSize"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The length is out of the allowed range.</exception>
    int GetMaxEnvelopeSize(int plaintextLength);
}
