namespace Levante.Keyshift.Tests.Shared;

/// <summary>Декоратор провайдера: считает вызовы и позволяет подменить поведение перед каждым из них.</summary>
internal sealed class RecordingProvider(IKeyWrappingProvider inner) : IKeyWrappingProvider
{
    private int _calls;

    public string ProviderId => inner.ProviderId;

    public ProviderCapabilities Capabilities { get; init; } = inner.Capabilities;

    /// <summary>Число обращений к KMS.</summary>
    public int Calls => Volatile.Read(ref _calls);

    /// <summary>Последняя привязка, переданная провайдеру.</summary>
    public byte[] LastBinding { get; private set; } = [];

    /// <summary>Последний ключ данных, прошедший через провайдер.</summary>
    public SecretKey? LastKey { get; private set; }

    /// <summary>Действие перед вызовом, например отказ или задержка.</summary>
    public Func<CancellationToken, Task>? Before { get; set; }

    /// <summary>Подмена результата обёртывания.</summary>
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
