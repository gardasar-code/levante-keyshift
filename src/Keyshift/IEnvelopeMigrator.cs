namespace Levante.Keyshift;

/// <summary>Migrates envelopes to the current write route.</summary>
/// <remarks>
/// Persisting the result is up to the application: write it conditionally on the revision (CAS), and on conflict
/// re-read the record. Until the result is persisted, the previous envelope remains readable. The interface is made to be called:
/// new members may be added to it.
/// </remarks>
public interface IEnvelopeMigrator
{
    /// <summary>Migrates an envelope.</summary>
    /// <param name="envelope">Envelope with an allowed read route.</param>
    /// <param name="context">Write context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The action and the resulting envelope.</returns>
    /// <exception cref="KeyshiftException">The envelope failed validation, the route is not allowed, or the KMS refused.</exception>
    /// <exception cref="ArgumentException">The context was not created by its factory.</exception>
    Task<MigrationResult> MigrateAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>
    /// Migrates many envelopes. Records that move between the same two keys go in shared requests if the providers support
    /// <see cref="ProviderCapabilities.Batch"/>. Rewrapping with a new version of the same key is done one by one.
    /// </summary>
    /// <param name="items">Envelopes, each with its own context. Limits: <see cref="EnvelopeBatch"/>.</param>
    /// <param name="cancellationToken">Cancellation token. After cancellation there are no partial results.</param>
    /// <returns>A result or an error for each record, in the order of <paramref name="items"/>.</returns>
    /// <remarks>Repeat only the records with an error: the others are done.</remarks>
    /// <exception cref="ArgumentException">The batch exceeds a limit, or a context was not created by its factory.</exception>
    /// <exception cref="NotSupportedException">This implementation does not support batches.</exception>
    Task<IReadOnlyList<MigrateItemResult>> MigrateBatchAsync(
        IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("LKS5105: this implementation does not support batches.");
}

/// <summary>Migration result.</summary>
/// <param name="Action">What was done.</param>
/// <param name="Envelope">
/// Resulting envelope. For <see cref="MigrationAction.Unchanged"/> this is the same memory; no storage write is needed.
/// </param>
public readonly record struct MigrationResult(MigrationAction Action, ReadOnlyMemory<byte> Envelope);

/// <summary>Migration action.</summary>
public enum MigrationAction
{
    /// <summary>The envelope already conforms to the policy. The bytes are unchanged.</summary>
    Unchanged = 0,

    /// <summary>Only the route and the wrapped key were replaced. The ciphertext, nonce, and tag are unchanged.</summary>
    Rewrapped = 1,

    /// <summary>
    /// The data was re-encrypted with a new data key, because the write route uses another data algorithm.
    /// </summary>
    Reencrypted = 2,
}
