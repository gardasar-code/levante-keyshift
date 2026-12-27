**Русский** | [English](README.md)

# Контракты

- [envelope.proto](envelope.proto) — схема тела контейнера Wire v1.
- Публичный API каждого пакета зафиксирован в файлах `PublicAPI.Shipped.txt` и `PublicAPI.Unshipped.txt`
  рядом с проектом. Анализатор `PublicApiAnalyzers` не даёт изменить его незаметно.

Опорная форма API:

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
