namespace Levante.Keyshift.Tests.Shared;

/// <summary>Provider decorator: counts calls and allows overriding the behavior before each of them.</summary>
internal sealed class RecordingProvider(IKeyWrappingProvider inner) : IKeyWrappingProvider
{
    private int _calls;

    public string ProviderId => inner.ProviderId;

    public ProviderCapabilities Capabilities { get; init; } = inner.Capabilities;

    /// <summary>Number of calls to the KMS.</summary>
    public int Calls => Volatile.Read(ref _calls);

    /// <summary>Last binding passed to the provider.</summary>
    public byte[] LastBinding { get; private set; } = [];

    /// <summary>Last data key that went through the provider.</summary>
    public SecretKey? LastKey { get; private set; }

    /// <summary>Action before the call, for example a failure or a delay.</summary>
    public Func<CancellationToken, Task>? Before { get; set; }

    /// <summary>Override of the wrap result.</summary>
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
        await EnterAsync(context, cancellationToken);
        await inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
    }

    public async Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
    {
        await EnterAsync(context, cancellationToken);
        return await inner.RewrapAsync(wrappedKey, context, cancellationToken);
    }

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
