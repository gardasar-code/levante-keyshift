using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Security.Cryptography;
using System.Text;

namespace Levante.Keyshift.Testing;

/// <summary>
/// Тестовый KMS на AES-256-GCM с версиями ключей, привязкой к контексту и обновлением обёртки. Ключи хранятся в памяти
/// процесса. Не для production.
/// </summary>
/// <param name="providerId">Имя провайдера.</param>
public sealed class InMemoryKeyWrappingProvider(string providerId) : IKeyWrappingProvider
{
    private const int KeySize = 32;
    private const int VersionSize = sizeof(int);
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int WrappedSize = VersionSize + NonceSize + SecretKey.Size + TagSize;

    private readonly ConcurrentDictionary<string, byte[][]> _keys = new(StringComparer.Ordinal);

    /// <inheritdoc/>
    public string ProviderId { get; } = providerId;

    /// <inheritdoc/>
    public ProviderCapabilities Capabilities => ProviderCapabilities.Rewrap | ProviderCapabilities.ContextBinding;

    /// <summary>Добавляет ключ со случайным значением.</summary>
    /// <param name="keyId">Логическое имя ключа.</param>
    /// <returns>Этот же провайдер.</returns>
    public InMemoryKeyWrappingProvider AddKey(string keyId) => AddKey(keyId, RandomNumberGenerator.GetBytes(KeySize));

    /// <summary>Добавляет ключ с заданным значением, например чтобы пережить перезапуск тестового процесса.</summary>
    /// <param name="keyId">Логическое имя ключа.</param>
    /// <param name="keyMaterial">Ровно 32 байта.</param>
    /// <returns>Этот же провайдер.</returns>
    /// <exception cref="ArgumentException">Ключ уже существует или имеет неверную длину.</exception>
    public InMemoryKeyWrappingProvider AddKey(string keyId, ReadOnlySpan<byte> keyMaterial)
    {
        if (keyMaterial.Length != KeySize)
        {
            throw new ArgumentException("LKS5301: ключ тестового KMS должен занимать ровно 32 байта.", nameof(keyMaterial));
        }

        return _keys.TryAdd(keyId, [keyMaterial.ToArray()])
            ? this
            : throw new ArgumentException("LKS5302: ключ с таким именем уже существует.", nameof(keyId));
    }

    /// <summary>Создаёт новую версию ключа. Старые версии остаются доступны для чтения.</summary>
    /// <param name="keyId">Логическое имя ключа.</param>
    public void RotateKey(string keyId) =>
        _keys.AddOrUpdate(
            keyId,
            static _ => throw new KeyNotFoundException("LKS5303: ключ не существует."),
            static (_, versions) => [.. versions, RandomNumberGenerator.GetBytes(KeySize)]);

    /// <inheritdoc/>
    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataKey);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Wrap(dataKey, context));
    }

    /// <inheritdoc/>
    public Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        cancellationToken.ThrowIfCancellationRequested();
        Unwrap(wrappedKey.Span, destination, context);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var dataKey = SecretKey.CreateEmpty();
        var version = Unwrap(wrappedKey.Span, dataKey, context);
        return Task.FromResult(version == GetVersions(context.KeyId).Length
            ? RewrapResult.Unchanged
            : RewrapResult.Changed(Wrap(dataKey, context)));
    }

    private static byte[] GetAssociatedData(WrapContext context) =>
        [.. Encoding.UTF8.GetBytes(context.KeyId), 0, .. context.Binding.Span];

    private static KeyProviderException Rejected() =>
        new(KeyshiftErrorCode.ProviderRejected, "тестовый KMS отклонил обёртку.");

    private byte[] Wrap(SecretKey dataKey, WrapContext context)
    {
        var versions = GetVersions(context.KeyId);
        var result = new byte[WrappedSize];
        BinaryPrimitives.WriteInt32BigEndian(result, versions.Length);
        var nonce = result.AsMemory(VersionSize, NonceSize);
        RandomNumberGenerator.Fill(nonce.Span);
        var state = (Key: versions[^1], Nonce: nonce, Result: result, Aad: GetAssociatedData(context));
        dataKey.Read(state, static (bytes, x) =>
        {
            using var aes = new AesGcm(x.Key, TagSize);
            aes.Encrypt(
                x.Nonce.Span,
                bytes,
                x.Result.AsSpan(VersionSize + NonceSize, SecretKey.Size),
                x.Result.AsSpan(WrappedSize - TagSize),
                x.Aad);
        });
        return result;
    }

    private int Unwrap(ReadOnlySpan<byte> wrappedKey, SecretKey destination, WrapContext context)
    {
        var versions = GetVersions(context.KeyId);
        var version = wrappedKey.Length == WrappedSize ? BinaryPrimitives.ReadInt32BigEndian(wrappedKey) : 0;
        if (version < 1 || version > versions.Length)
        {
            throw Rejected();
        }

        Span<byte> dataKey = stackalloc byte[SecretKey.Size];
        try
        {
            using var aes = new AesGcm(versions[version - 1], TagSize);
            aes.Decrypt(
                wrappedKey.Slice(VersionSize, NonceSize),
                wrappedKey.Slice(VersionSize + NonceSize, SecretKey.Size),
                wrappedKey[^TagSize..],
                dataKey,
                GetAssociatedData(context));
            destination.Import(dataKey);
            return version;
        }
        catch (AuthenticationTagMismatchException)
        {
            throw Rejected();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    private byte[][] GetVersions(string keyId) =>
        _keys.TryGetValue(keyId, out var versions)
            ? versions
            : throw new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "ключ недоступен в тестовом KMS.");
}
