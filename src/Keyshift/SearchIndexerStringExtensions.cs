using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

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

        var bytes = Encode(value);
        try
        {
            return await indexer.ComputeAsync(bytes, context, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(bytes);
        }
    }

    private static byte[] Encode(string value)
    {
        try
        {
            // The first pass checks the whole string, so the second one cannot fail and leave a partly filled array.
            var bytes = new byte[EncryptionContext.GetByteCount(value)];
            EncryptionContext.GetBytes(value, bytes);
            return bytes;
        }
        catch (EncoderFallbackException)
        {
            // The original exception holds a character of the data, so it is not passed on.
            throw new ArgumentException("LKS5106: the string has an unpaired surrogate.", nameof(value));
        }
    }
}
