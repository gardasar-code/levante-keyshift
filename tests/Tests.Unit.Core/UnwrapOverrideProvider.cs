namespace Levante.Keyshift.Tests.Unit.Core;

/// <summary>Adapter with its own unwrap: it decides what to write to the key and how to fail.</summary>
internal sealed class UnwrapOverrideProvider(IKeyWrappingProvider inner, Action<SecretKey> unwrap) : IKeyWrappingProvider
{
    public string ProviderId => inner.ProviderId;

    public ProviderCapabilities Capabilities => ProviderCapabilities.None;

    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
        inner.WrapAsync(dataKey, context, cancellationToken);

    public Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken)
    {
        unwrap(destination);
        return Task.CompletedTask;
    }
}
