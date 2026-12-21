using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;

namespace Levante.Keyshift;

public sealed record EncryptionContext(Guid TenantId, string Purpose, string ResourceId);
public sealed record KeyReference(string ProviderId, string KeyId);
public sealed record WrappedKey(KeyReference Reference, ReadOnlyMemory<byte> Ciphertext);
public enum CryptoError
{
    InvalidInput, InvalidEnvelope, UnsupportedVersion, UnsupportedAlgorithm,
    PolicyViolation, ProviderNotFound, ProviderUnavailable, ProviderTimeout,
    AccessDenied, KeyNotFound, KeyRevoked, AuthenticationFailed, ProviderRejected
}
public abstract record Result<T>
{
    private Result() { }
    public sealed record Success(T Value) : Result<T>;
    public sealed record Failure(CryptoError Code) : Result<T>;
}
public interface ICryptographyService
{
    Task<Result<byte[]>> EncryptAsync(ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken ct = default);
    Task<Result<byte[]>> DecryptAsync(ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken ct = default);
}
public interface IKeyWrappingProvider
{
    string ProviderId { get; }
    Task<Result<WrappedKey>> WrapAsync(ReadOnlyMemory<byte> dataKey, KeyReference key, CancellationToken ct = default);
    Task<Result<SecretKey>> UnwrapAsync(WrappedKey wrappedKey, CancellationToken ct = default);
}
public interface IKeyRewrappingProvider
{
    Task<Result<WrappedKey>> RewrapAsync(WrappedKey key, CancellationToken ct = default);
}
public interface IEnvelopeMigration
{
    Task<Result<byte[]>> MigrateAsync(ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken ct = default);
}
public interface IAeadAlgorithm
{
    uint Id { get; }
    int KeySize { get; }
    int NonceSize { get; }
    int TagSize { get; }
    void Encrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> plaintext,
        Span<byte> ciphertext, Span<byte> tag, ReadOnlySpan<byte> aad);
    void Decrypt(ReadOnlySpan<byte> key, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag, Span<byte> plaintext, ReadOnlySpan<byte> aad);
}
// Exclusive ownership. Do not retain a span across await or share with another thread.
public sealed class SecretKey : IDisposable
{
    private byte[]? _owned;
    public SecretKey(byte[] owned) => _owned = owned ?? throw new ArgumentNullException(nameof(owned));
    public ReadOnlySpan<byte> Bytes => _owned ?? throw new ObjectDisposedException(nameof(SecretKey));
    public void Dispose()
    {
        var buffer = Interlocked.Exchange(ref _owned, null);
        if (buffer is not null) CryptographicOperations.ZeroMemory(buffer);
    }
}
