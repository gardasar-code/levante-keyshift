using System.Security.Cryptography;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <inheritdoc cref="ISearchIndexer"/>
internal sealed class SearchIndexer(PolicySnapshotHolder policies, KeyshiftTelemetry telemetry) : ISearchIndexer
{
    private const string IndexBatch = "index_batch";

    public async Task<byte[]> ComputeAsync(
        ReadOnlyMemory<byte> value, SearchIndexContext context, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start("index");
        try
        {
            var route = policies.Current.ResolveIndex(context, value.Length);
            operation.SetRoute(route.Provider.ProviderId, isWriteRoute: null);
            var results = await CallAsync(
                route, [SearchIndexInput.ComputeDigest(context, value.Span)], cancellationToken).ConfigureAwait(false);
            return results[0].Index ?? throw results[0].Error!;
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
    }

    public async Task<IReadOnlyList<SearchIndexResult>> ComputeBatchAsync(
        IReadOnlyList<SearchIndexItem> items, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start(IndexBatch);
        try
        {
            var entries = EnvelopeBatch.CreateEntries(items);
            cancellationToken.ThrowIfCancellationRequested();
            var policy = policies.Current;
            foreach (var entry in entries)
            {
                entry.Prepare(policy);
            }

            // After a transient failure the rest of this KMS fails without a call, as in BatchCalls.
            var outages = new Dictionary<IKeyWrappingProvider, KeyshiftException>();
            foreach (var group in entries.Where(static x => x.Error is null).GroupBy(static x => x.Route!))
            {
                await ComputeAsync(group.Key, [.. group], outages, cancellationToken).ConfigureAwait(false);
            }

            foreach (var entry in entries)
            {
                telemetry.RecordBatchRecord(
                    operation, IndexBatch, entry.Error, entry.Route?.Provider.ProviderId, isWriteRoute: null);
            }

            return Array.ConvertAll(
                entries, static x => x.Error is { } error ? new SearchIndexResult(error) : new SearchIndexResult(x.Index));
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
    }

    private static async Task ComputeAsync(
        ResolvedRoute route,
        SearchIndexEntry[] entries,
        Dictionary<IKeyWrappingProvider, KeyshiftException> outages,
        CancellationToken cancellationToken)
    {
        if (!outages.TryGetValue(route.Provider, out var failure))
        {
            try
            {
                var results = await CallAsync(
                    route, Array.ConvertAll(entries, static x => x.ComputeDigest()), cancellationToken).ConfigureAwait(false);
                for (var i = 0; i < entries.Length; i++)
                {
                    (entries[i].Index, entries[i].Error) = results[i];
                }

                return;
            }
            catch (KeyshiftException exception)
            {
                failure = exception;
                if (exception.IsTransient)
                {
                    outages[route.Provider] = exception;
                }
            }
        }

        foreach (var entry in entries)
        {
            entry.Error = failure;
        }
    }

    /// <summary>Calls the KMS and zeroes the digests: a predictable value can be guessed from its digest without a key.</summary>
    /// <returns>Either an index of 32 bytes or an error for each digest.</returns>
    private static async Task<(byte[]? Index, KeyshiftException? Error)[]> CallAsync(
        ResolvedRoute route, byte[][] digests, CancellationToken cancellationToken)
    {
        try
        {
            return await ProviderCalls.GuardAsync(
                async () =>
                {
                    var results = await ((IIndexKeyProvider)route.Provider).ComputeIndexBatchAsync(
                        route.KeyId, Array.ConvertAll(digests, static x => new ReadOnlyMemory<byte>(x)), cancellationToken)
                        .ConfigureAwait(false);
                    ProviderCalls.CheckCount(results, digests.Length);
                    return results.Select(static x => x switch
                    {
                        { Error: { } error } => ((byte[]?)null, (KeyshiftException?)error),
                        { Index.Length: SearchIndexInput.Size } => (x.Index.ToArray(), null),
                        _ => (null, new KeyProviderException(
                            KeyshiftErrorCode.ProviderRejected, "the provider returned an index of invalid length.")),
                    }).ToArray();
                },
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            foreach (var digest in digests)
            {
                CryptographicOperations.ZeroMemory(digest);
            }
        }
    }
}

/// <summary>State of one value of a batch.</summary>
internal sealed class SearchIndexEntry(SearchIndexItem item)
{
    public int Size => item.Value.Length;

    /// <summary>Route of the index key. Not set if the policy refused the value.</summary>
    public ResolvedRoute? Route { get; private set; }

    public byte[]? Index { get; set; }

    public KeyshiftException? Error { get; set; }

    /// <exception cref="ArgumentException">The context was created bypassing the factory.</exception>
    public void Prepare(PolicySnapshot policy)
    {
        try
        {
            Route = policy.ResolveIndex(item.Context, item.Value.Length);
        }
        catch (KeyshiftException exception)
        {
            Error = exception;
        }
    }

    public byte[] ComputeDigest() => SearchIndexInput.ComputeDigest(item.Context, item.Value.Span);
}
