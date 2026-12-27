using System.Buffers;

namespace Levante.Keyshift;

/// <summary>Encrypts data with a fresh key and protects that key in the KMS selected by the policy.</summary>
/// <remarks>
/// The instance is thread-safe. Each operation on one record makes one KMS call. The interface is made to be called: new members
/// may be added to it. A test double can create its results with <see cref="SensitiveBuffer.CopyFrom"/> and the public constructors
/// of the batch types.
/// </remarks>
public interface IEnvelopeEncryptor
{
    /// <summary>Encrypts data and returns a new envelope.</summary>
    /// <param name="plaintext">Data. Must not change until the operation completes.</param>
    /// <param name="context">Trusted context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Opaque envelope for storage.</returns>
    /// <exception cref="KeyshiftException">The operation was rejected by the policy or the KMS.</exception>
    /// <exception cref="ArgumentException">The context was not created by its factory.</exception>
    Task<byte[]> EncryptAsync(
        ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>Encrypts data directly into the caller's buffer.</summary>
    /// <param name="plaintext">Data. Must not change until the operation completes.</param>
    /// <param name="context">Trusted context.</param>
    /// <param name="destination">Destination. Nothing is written to it on failure.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Number of bytes written.</returns>
    /// <exception cref="KeyshiftException">The operation was rejected by the policy or the KMS.</exception>
    /// <exception cref="ArgumentException">The context was not created by its factory.</exception>
    Task<int> EncryptAsync(
        ReadOnlyMemory<byte> plaintext,
        EncryptionContext context,
        IBufferWriter<byte> destination,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Encrypts many records, each with its own data key. Records with the same KMS and key go in one request if the provider
    /// supports <see cref="ProviderCapabilities.Batch"/>; otherwise the calls are made one by one.
    /// </summary>
    /// <param name="items">
    /// Data, each with its own context. The data must not change until the operation completes. Limits: <see cref="EnvelopeBatch"/>.
    /// </param>
    /// <param name="cancellationToken">Cancellation token. After cancellation there are no partial results.</param>
    /// <returns>An envelope or an error for each record, in the order of <paramref name="items"/>.</returns>
    /// <remarks>Repeat only the records with an error: the others are done.</remarks>
    /// <exception cref="ArgumentException">The batch exceeds a limit, or a context was not created by its factory.</exception>
    /// <exception cref="NotSupportedException">This implementation does not support batches.</exception>
    Task<IReadOnlyList<EncryptItemResult>> EncryptBatchAsync(
        IReadOnlyList<EncryptBatchItem> items, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("LKS5105: this implementation does not support batches.");

    /// <summary>Verifies and decrypts an envelope.</summary>
    /// <param name="envelope">Envelope.</param>
    /// <param name="context">The same context as used for writing.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Data. The caller must dispose the buffer.</returns>
    /// <exception cref="KeyshiftException">The envelope, context, or route failed validation, or the KMS refused.</exception>
    /// <exception cref="ArgumentException">The context was not created by its factory.</exception>
    Task<SensitiveBuffer> DecryptAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Verifies and decrypts many envelopes. Records with the same KMS, key and data algorithm go in one request if the
    /// provider supports <see cref="ProviderCapabilities.Batch"/>; otherwise the calls are made one by one.
    /// </summary>
    /// <param name="items">Envelopes, each with its own context. Limits: <see cref="EnvelopeBatch"/>.</param>
    /// <param name="cancellationToken">Cancellation token. After cancellation there are no partial results.</param>
    /// <returns>
    /// Data or an error for each record, in the order of <paramref name="items"/>. The caller must dispose the result.
    /// </returns>
    /// <exception cref="ArgumentException">The batch exceeds a limit, or a context was not created by its factory.</exception>
    /// <exception cref="NotSupportedException">This implementation does not support batches.</exception>
    Task<DecryptBatchResult> DecryptBatchAsync(
        IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("LKS5105: this implementation does not support batches.");

    /// <summary>Gets the upper bound of the envelope size for any route and wrapped key.</summary>
    /// <param name="plaintextLength">Data length, from 0 to <see cref="EnvelopeFormat.MaxPlaintextSize"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">The length is out of the allowed range.</exception>
    int GetMaxEnvelopeSize(int plaintextLength);
}
