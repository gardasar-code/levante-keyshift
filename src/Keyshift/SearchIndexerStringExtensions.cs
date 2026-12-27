using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>Calculates indexes of strings as UTF-8.</summary>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public static class SearchIndexerStringExtensions
{
    /// <summary>Calculates the index of a string. It is the same as the index of its UTF-8 bytes.</summary>
    /// <param name="indexer">Indexer.</param>
    /// <param name="value">
    /// Normalized string. The SDK changes neither the case nor the Unicode form: two forms of <c>é</c> give different indexes.
    /// </param>
    /// <param name="context">Trusted context.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Index, 32 bytes.</returns>
    /// <remarks>The temporary UTF-8 copy is zeroed, the string itself is not.</remarks>
    /// <exception cref="KeyshiftException">The operation was rejected by the policy or the KMS.</exception>
    /// <exception cref="ArgumentException">
    /// The string has an unpaired surrogate (<c>LKS5106</c>), or the context was not created by its factory.
    /// </exception>
    public static async Task<byte[]> ComputeStringAsync(
        this ISearchIndexer indexer, string value, SearchIndexContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(indexer);
        ArgumentNullException.ThrowIfNull(value);

        var bytes = EnvelopeEncryptorStringExtensions.Encode(value, nameof(value));
        try
        {
            return await indexer.ComputeAsync(bytes, context, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }
}
