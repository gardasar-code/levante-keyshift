namespace Levante.Keyshift;

/// <summary>Migrates a single envelope to the current write route.</summary>
/// <remarks>
/// Persisting the result is up to the application: write it conditionally on the revision (CAS), and on conflict
/// re-read the record. Until the result is persisted, the previous envelope remains readable.
/// </remarks>
public interface IEnvelopeMigrator
{
    /// <summary>Migrates an envelope.</summary>
    /// <param name="envelope">Envelope with an allowed read route.</param>
    /// <param name="context">Write context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The action and the resulting envelope.</returns>
    /// <exception cref="KeyshiftException">The envelope failed validation, the route is not allowed, or the KMS refused.</exception>
    Task<MigrationResult> MigrateAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);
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
    /// The data was re-encrypted with a new key. Required when the data algorithm changes. V1 knows one algorithm
    /// and does not return this value yet.
    /// </summary>
    Reencrypted = 2,
}
