[Русский](README.ru.md) | **English**

# Contracts

- [envelope.proto](envelope.proto) — schema of the Wire v1 container body.
- The public API of each package is recorded in the `PublicAPI.Shipped.txt` and `PublicAPI.Unshipped.txt` files
  next to the project. The `PublicApiAnalyzers` analyzer prevents it from changing unnoticed.

Reference shape of the API:

```csharp
public interface IEnvelopeEncryptor
{
    Task<byte[]> EncryptAsync(ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default);
    Task<int> EncryptAsync(ReadOnlyMemory<byte> plaintext, EncryptionContext context, IBufferWriter<byte> destination, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<EncryptItemResult>> EncryptBatchAsync(IReadOnlyList<EncryptBatchItem> items, CancellationToken cancellationToken = default);
    Task<SensitiveBuffer> DecryptAsync(ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);
    Task<DecryptBatchResult> DecryptBatchAsync(IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default);
    int GetMaxEnvelopeSize(int plaintextLength);
}

public interface IEnvelopeMigrator
{
    Task<MigrationResult> MigrateAsync(ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<MigrateItemResult>> MigrateBatchAsync(IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default);
}

public interface IKeyWrappingProvider
{
    string ProviderId { get; }
    ProviderCapabilities Capabilities { get; }
    Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default);
    Task UnwrapAsync(ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken = default);
    Task<RewrapResult> RewrapAsync(ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default);
}

public interface IBatchKeyWrappingProvider
{
    Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken = default);
    Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken = default);
}

public interface IKeyRouteValidator
{
    bool CanServe(string keyId);
}
```
