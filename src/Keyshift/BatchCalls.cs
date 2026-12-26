using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <summary>
/// KMS calls of one batch operation. The error of a record goes to its entry. Only cancellation is thrown.
/// </summary>
/// <remarks>
/// After a transient failure of a provider its remaining records fail without a call: otherwise the operation would wait for the
/// timeout of an unavailable KMS again for every key or record.
/// </remarks>
internal sealed class BatchCalls
{
    private readonly Dictionary<IKeyWrappingProvider, KeyshiftException> _outages = [];

    /// <summary>Unwraps the data keys into <see cref="BatchEntry.Key"/>.</summary>
    public Task UnwrapAsync(
        ResolvedRoute route,
        IEnumerable<BatchEntry> entries,
        Func<BatchEntry, ReadOnlyMemory<byte>> getWrappedKey,
        CancellationToken cancellationToken) =>
        RunAsync(
            route,
            entries,
            async entry => entry.Key = await ProviderCalls.UnwrapAsync(
                route, getWrappedKey(entry), entry.AssociatedData, cancellationToken).ConfigureAwait(false),
            async (provider, batch) =>
            {
                var items = Array.ConvertAll(batch, entry => new UnwrapBatchItem(
                    getWrappedKey(entry),
                    entry.Key = SecretKey.CreateEmpty(),
                    ProviderCalls.CreateContext(route, entry.AssociatedData).Binding));
                var results = await provider.UnwrapBatchAsync(route.KeyId, items, cancellationToken).ConfigureAwait(false);
                CheckCount(results, batch);
                return [.. batch.Select((entry, i) => results[i].Error ?? (entry.Key.HasValue ? null : ProviderCalls.MissingKey()))];
            },
            cancellationToken);

    /// <summary>Wraps the data keys into <see cref="BatchEntry.NewWrappedKey"/>.</summary>
    public Task WrapAsync(ResolvedRoute route, IEnumerable<BatchEntry> entries, CancellationToken cancellationToken) =>
        RunAsync(
            route,
            entries,
            async entry => entry.NewWrappedKey = await ProviderCalls.WrapAsync(
                route, entry.Key, entry.AssociatedData, cancellationToken).ConfigureAwait(false),
            async (provider, batch) =>
            {
                var items = Array.ConvertAll(batch, entry => new WrapBatchItem(
                    entry.Key, ProviderCalls.CreateContext(route, entry.AssociatedData).Binding));
                var results = await provider.WrapBatchAsync(route.KeyId, items, cancellationToken).ConfigureAwait(false);
                CheckCount(results, batch);
                return [.. batch.Select((entry, i) =>
                {
                    var result = results[i];
                    entry.NewWrappedKey = result.WrappedKey;
                    return result.Error
                        ?? (ProviderCalls.IsValidWrappedKey(result.WrappedKey.Length) ? null : ProviderCalls.InvalidWrappedKey());
                })];
            },
            cancellationToken);

    /// <summary>Calls the KMS of the route for each entry in turn.</summary>
    public async Task ForEachAsync(
        IEnumerable<BatchEntry> entries, Func<BatchEntry, ResolvedRoute> getRoute, Func<BatchEntry, Task> call)
    {
        foreach (var entry in entries)
        {
            var provider = getRoute(entry).Provider;
            if (_outages.TryGetValue(provider, out var outage))
            {
                entry.Fail(outage);
                continue;
            }

            try
            {
                await call(entry).ConfigureAwait(false);
            }
            catch (KeyshiftException exception)
            {
                entry.Fail(exception);
                RecordOutage(provider, exception);
            }
        }
    }

    private async Task RunAsync(
        ResolvedRoute route,
        IEnumerable<BatchEntry> entries,
        Func<BatchEntry, Task> callSingle,
        Func<IBatchKeyWrappingProvider, BatchEntry[], Task<KeyshiftException?[]>> callBatch,
        CancellationToken cancellationToken)
    {
        BatchEntry[] batch = [.. entries.Where(static x => x.Error is null)];
        if (batch.Length == 0)
        {
            return;
        }

        if (!route.Provider.Capabilities.HasFlag(ProviderCapabilities.Batch)
            || route.Provider is not IBatchKeyWrappingProvider provider)
        {
            await ForEachAsync(batch, _ => route, callSingle).ConfigureAwait(false);
            return;
        }

        if (_outages.TryGetValue(route.Provider, out var outage))
        {
            FailAll(batch, outage);
            return;
        }

        try
        {
            var errors = await ProviderCalls.GuardAsync(() => callBatch(provider, batch), cancellationToken).ConfigureAwait(false);
            for (var i = 0; i < batch.Length; i++)
            {
                if (errors[i] is { } error)
                {
                    batch[i].Fail(error);
                }
            }
        }
        catch (KeyshiftException exception)
        {
            FailAll(batch, exception);
            RecordOutage(route.Provider, exception);
        }
    }

    private static void FailAll(BatchEntry[] batch, KeyshiftException error)
    {
        foreach (var entry in batch)
        {
            entry.Fail(error);
        }
    }

    private void RecordOutage(IKeyWrappingProvider provider, KeyshiftException exception)
    {
        if (exception.IsTransient)
        {
            _outages[provider] = exception;
        }
    }

    private static void CheckCount<T>(IReadOnlyList<T> results, BatchEntry[] batch)
    {
        if (results.Count != batch.Length)
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderRejected, "the provider returned a different number of results.");
        }
    }
}
