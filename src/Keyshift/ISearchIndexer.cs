using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>
/// Calculates indexes for exact search on encrypted fields. Equal values of one tenant and purpose give equal indexes, so the database
/// can search them and keep them unique.
/// </summary>
/// <remarks>
/// <para><b>An index discloses which records have equal values.</b> Do not use it for fields with few possible values, such as a status or
/// a city: they can be guessed from the frequencies without any key.</para>
/// <para>The SDK does not normalize values: <c>User@example.com</c> and <c>user@example.com</c> give different indexes, and a search by the wrong form
/// finds nothing without an error. Use one function for writing and for searching.</para>
/// <para>An empty value has an index too, and a <see langword="null"/> array counts as an empty value. If the field is missing, do not calculate an
/// index: otherwise all such records are equal.</para>
/// <para>An index is not authenticated. After a search decrypt the record and compare the value.</para>
/// </remarks>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public interface ISearchIndexer
{
    /// <summary>Calculates the index of a value with one KMS call.</summary>
    /// <param name="value">Normalized value. The size limit is <see cref="PolicyOptions.MaxPlaintextSize"/>, as for encryption.</param>
    /// <param name="context">Trusted context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Index, 32 bytes. Store it in full next to the envelope.</returns>
    /// <exception cref="KeyshiftException">
    /// The operation was rejected by the policy or the KMS. Do not save the record without its index.
    /// </exception>
    /// <exception cref="ArgumentException">The context was not created by its factory.</exception>
    Task<byte[]> ComputeAsync(
        ReadOnlyMemory<byte> value, SearchIndexContext context, CancellationToken cancellationToken = default);

    /// <summary>Calculates up to 128 indexes, one KMS call for each index key.</summary>
    /// <param name="items">Values, at most <see cref="EnvelopeBatch.MaxCount"/> and <see cref="EnvelopeBatch.MaxTotalSize"/> in total.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>An index or an error for each value, in the order of the request.</returns>
    /// <exception cref="ArgumentException">The batch is too large, or a context was not created by its factory.</exception>
    Task<IReadOnlyList<SearchIndexResult>> ComputeBatchAsync(
        IReadOnlyList<SearchIndexItem> items, CancellationToken cancellationToken = default);
}

/// <summary>Value of a batch.</summary>
/// <param name="Value">Normalized value.</param>
/// <param name="Context">Context of this value.</param>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public readonly record struct SearchIndexItem(ReadOnlyMemory<byte> Value, SearchIndexContext Context);

/// <summary>Result for one value of a batch: either the index or an error.</summary>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public sealed class SearchIndexResult
{
    /// <summary>Creates the result of a processed value.</summary>
    /// <param name="index">Index, 32 bytes.</param>
    public SearchIndexResult(ReadOnlyMemory<byte> index)
    {
        ArgumentOutOfRangeException.ThrowIfNotEqual(index.Length, HMACSHA256.HashSizeInBytes, nameof(index));
        Index = index;
    }

    /// <summary>Creates the result of a failed value.</summary>
    /// <param name="error">Why the value failed.</param>
    public SearchIndexResult(KeyshiftException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        Error = error;
    }

    /// <summary>Whether the index was calculated.</summary>
    [MemberNotNullWhen(true, nameof(Index))]
    [MemberNotNullWhen(false, nameof(Error))]
    public bool IsSuccess => Error is null;

    /// <summary>Index, 32 bytes, or <see langword="null"/> if the value failed.</summary>
    public ReadOnlyMemory<byte>? Index { get; }

    /// <summary>The same error that <see cref="ISearchIndexer.ComputeAsync"/> would throw for this value.</summary>
    public KeyshiftException? Error { get; }
}
