using System.Security.Cryptography;

namespace Levante.Keyshift.Tests.Allocations;

/// <summary>
/// KMS that allocates nothing and completes synchronously, so only the core is measured. Remembers the last data key.
/// </summary>
internal sealed class InstantProvider(string providerId) : IKeyWrappingProvider
{
    private readonly byte[] _dataKey = new byte[SecretKey.Size];
    private readonly Task<byte[]> _wrapped = Task.FromResult(RandomNumberGenerator.GetBytes(64));

    public string ProviderId => providerId;

    public ProviderCapabilities Capabilities => ProviderCapabilities.ContextBinding;

    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        dataKey.Read(_dataKey, static (bytes, destination) => bytes.CopyTo(destination));
        return _wrapped;
    }

    public Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default)
    {
        destination.Import(_dataKey);
        return Task.CompletedTask;
    }
}
