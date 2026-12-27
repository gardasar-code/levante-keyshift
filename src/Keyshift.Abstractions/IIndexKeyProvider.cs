using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift;

/// <summary>
/// Optional addition to <see cref="IKeyWrappingProvider"/>: calculates search indexes with a key that never leaves the KMS. Used only
/// if the provider also declares <see cref="ProviderCapabilities.SearchIndex"/>.
/// </summary>
/// <remarks>
/// <para>Implement it on the same object as <see cref="IKeyWrappingProvider"/>. A wrapper around a provider must forward it
/// explicitly, otherwise a policy with indexes is rejected.</para>
/// <para>The index is HMAC-SHA-256 of the digest. The same key and digest must always give the same bytes, also after a rotation of the key
/// in the KMS: another result makes stored records impossible to find, without any error. If the KMS has key versions, always use the
/// first one.</para>
/// <para>The result has exactly one entry for each digest, in the same order. If the request as a whole failed, or the KMS response
/// cannot be matched to the digests, the method throws.</para>
/// </remarks>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public interface IIndexKeyProvider
{
    /// <summary>Calculates indexes.</summary>
    /// <param name="keyId">Logical name of the index key, already validated by the policy.</param>
    /// <param name="digests">Digests, 32 bytes each. The core passes at most 128.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>An index of 32 bytes or an error for each digest.</returns>
    /// <exception cref="KeyshiftException">The KMS refused the whole request or is unavailable.</exception>
    Task<IReadOnlyList<IndexKeyResult>> ComputeIndexBatchAsync(
        string keyId, IReadOnlyList<ReadOnlyMemory<byte>> digests, CancellationToken cancellationToken = default);
}

/// <summary>Result of calculating one index.</summary>
/// <param name="Index">Index, 32 bytes. Empty if there is an error.</param>
/// <param name="Error">Why this digest was rejected.</param>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public readonly record struct IndexKeyResult(ReadOnlyMemory<byte> Index, KeyshiftException? Error = null);
