using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

/// <summary>In-memory KMS that counts the calls. A batch is one call.</summary>
internal sealed class CountingKms : IKeyWrappingProvider, IBatchKeyWrappingProvider
{
    private readonly InMemoryKeyWrappingProvider _inner = new InMemoryKeyWrappingProvider("kms").AddKey("key");
    private int _calls;

    /// <summary>Number of the call that fails, counted from the last <see cref="TakeCalls"/>.</summary>
    public int? FailingCall { get; set; }

    public string ProviderId => _inner.ProviderId;

    public ProviderCapabilities Capabilities => _inner.Capabilities;

    /// <summary>Returns the number of calls and starts from zero.</summary>
    public int TakeCalls() => Interlocked.Exchange(ref _calls, 0);

    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        Count();
        return _inner.WrapAsync(dataKey, context, cancellationToken);
    }

    public Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken = default)
    {
        Count();
        return _inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
    }

    public Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        Count();
        return _inner.RewrapAsync(wrappedKey, context, cancellationToken);
    }

    public Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
        string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken = default)
    {
        Count();
        return _inner.WrapBatchAsync(keyId, items, cancellationToken);
    }

    public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
        string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken = default)
    {
        Count();
        return _inner.UnwrapBatchAsync(keyId, items, cancellationToken);
    }

    private void Count()
    {
        if (Interlocked.Increment(ref _calls) == FailingCall)
        {
            throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "test failure.", isTransient: true);
        }
    }
}
