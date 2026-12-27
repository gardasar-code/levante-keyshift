namespace Levante.Keyshift.Tests.Shared;

/// <summary>Provider decorator: counts calls and allows overriding the behavior before each of them.</summary>
internal sealed class RecordingProvider(IKeyWrappingProvider inner) : IKeyWrappingProvider, IBatchKeyWrappingProvider, IIndexKeyProvider
{
    private int _calls;

    public string ProviderId => inner.ProviderId;

    public ProviderCapabilities Capabilities { get; init; } = inner.Capabilities;

    /// <summary>Number of calls to the KMS.</summary>
    public int Calls => Volatile.Read(ref _calls);

    /// <summary>Number of unwrap calls.</summary>
    public int Unwraps { get; private set; }

    /// <summary>Sizes of the batches, in the order of the calls.</summary>
    public List<int> Batches { get; } = [];

    /// <summary>All data keys that went through the provider in batches.</summary>
    public List<SecretKey> BatchKeys { get; } = [];

    /// <summary>Action after a batch call, when the data keys are already filled.</summary>
    public Action? AfterBatch { get; set; }

    /// <summary>Override of the results of a batch wrap.</summary>
    public Func<IReadOnlyList<WrapBatchResult>, IReadOnlyList<WrapBatchResult>>? ChangeWrappedBatch { get; set; }

    /// <summary>Override of the results of a batch unwrap.</summary>
    public Func<IReadOnlyList<UnwrapBatchResult>, IReadOnlyList<UnwrapBatchResult>>? ChangeUnwrappedBatch { get; set; }

    /// <summary>Digests passed to the provider for search indexes. The memory of the core itself, not a copy.</summary>
    public List<ReadOnlyMemory<byte>> Digests { get; } = [];

    /// <summary>Override of the calculated search indexes.</summary>
    public Func<IReadOnlyList<IndexKeyResult>, IReadOnlyList<IndexKeyResult>>? ChangeIndexes { get; set; }

    /// <summary>Override of the addresses of the keys.</summary>
    public Func<string, IReadOnlyList<string>>? ChangeAddresses { get; init; }

    /// <summary>Last binding passed to the provider.</summary>
    public byte[] LastBinding { get; private set; } = [];

    /// <summary>Last data key that went through the provider.</summary>
    public SecretKey? LastKey { get; private set; }

    /// <summary>Action before the call, for example a failure or a delay.</summary>
    public Func<CancellationToken, Task>? Before { get; set; }

    /// <summary>Action before an unwrap only.</summary>
    public Action? BeforeUnwrap { get; set; }

    /// <summary>Override of the wrapped key returned by a wrap or rewrap.</summary>
    public Func<byte[], byte[]>? ChangeWrapped { get; set; }

    public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken)
    {
        LastKey = dataKey;
        await EnterAsync(context, cancellationToken);
        var wrapped = await inner.WrapAsync(dataKey, context, cancellationToken);
        return ChangeWrapped?.Invoke(wrapped) ?? wrapped;
    }

    public async Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken)
    {
        LastKey = destination;
        Unwraps++;
        await EnterAsync(context, cancellationToken);
        BeforeUnwrap?.Invoke();
        await inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
    }

    public async Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
    {
        await EnterAsync(context, cancellationToken);
        var result = await inner.RewrapAsync(wrappedKey, context, cancellationToken);
        return result.IsChanged && ChangeWrapped is { } change
            ? RewrapResult.Changed(change(result.WrappedKey.ToArray()))
            : result;
    }

    public async Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
        string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken)
    {
        Batches.Add(items.Count);
        BatchKeys.AddRange(items.Select(static x => x.DataKey));
        await EnterAsync(new WrapContext(keyId, items[0].Binding), cancellationToken);
        var results = await ((IBatchKeyWrappingProvider)inner).WrapBatchAsync(keyId, items, cancellationToken);
        AfterBatch?.Invoke();
        return ChangeWrappedBatch is { } change ? change(results) : results;
    }

    public async Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
        string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken)
    {
        Batches.Add(items.Count);
        BatchKeys.AddRange(items.Select(static x => x.Destination));
        await EnterAsync(new WrapContext(keyId, items[0].Binding), cancellationToken);
        BeforeUnwrap?.Invoke();
        var results = await ((IBatchKeyWrappingProvider)inner).UnwrapBatchAsync(keyId, items, cancellationToken);
        AfterBatch?.Invoke();
        return ChangeUnwrappedBatch is { } change ? change(results) : results;
    }

    public async Task<IReadOnlyList<IndexKeyResult>> ComputeIndexBatchAsync(
        string keyId, IReadOnlyList<ReadOnlyMemory<byte>> digests, CancellationToken cancellationToken)
    {
        Batches.Add(digests.Count);
        Digests.AddRange(digests);
        await EnterAsync(new WrapContext(keyId), cancellationToken);
        var results = await ((IIndexKeyProvider)inner).ComputeIndexBatchAsync(keyId, digests, cancellationToken);
        return ChangeIndexes is { } change ? change(results) : results;
    }

    public IReadOnlyList<string> GetKeyAddresses(string keyId) =>
        ChangeAddresses is { } change ? change(keyId) : ((IIndexKeyProvider)inner).GetKeyAddresses(keyId);

    private async Task EnterAsync(WrapContext context, CancellationToken cancellationToken)
    {
        Interlocked.Increment(ref _calls);
        LastBinding = context.Binding.ToArray();
        if (Before is { } before)
        {
            await before(cancellationToken);
        }
    }
}
