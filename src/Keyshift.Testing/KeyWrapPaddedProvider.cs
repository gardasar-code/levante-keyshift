using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace Levante.Keyshift.Testing;

/// <summary>
/// Второй, независимый тестовый KMS на AES Key Wrap with Padding (RFC 5649). Намеренно не поддерживает ни одной
/// дополнительной возможности, чтобы проверять минимальный контракт. Не для production.
/// </summary>
/// <param name="providerId">Имя провайдера.</param>
public sealed class KeyWrapPaddedProvider(string providerId) : IKeyWrappingProvider
{
    private readonly ConcurrentDictionary<string, byte[]> _keys = new(StringComparer.Ordinal);

    /// <inheritdoc/>
    public string ProviderId { get; } = providerId;

    /// <inheritdoc/>
    public ProviderCapabilities Capabilities => ProviderCapabilities.None;

    /// <summary>Добавляет ключ со случайным значением.</summary>
    /// <param name="keyId">Логическое имя ключа.</param>
    /// <returns>Этот же провайдер.</returns>
    /// <exception cref="ArgumentException">Ключ уже существует.</exception>
    public KeyWrapPaddedProvider AddKey(string keyId) =>
        _keys.TryAdd(keyId, RandomNumberGenerator.GetBytes(32))
            ? this
            : throw new ArgumentException("LKS5302: ключ с таким именем уже существует.", nameof(keyId));

    /// <inheritdoc/>
    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataKey);
        cancellationToken.ThrowIfCancellationRequested();
        using var aes = CreateAes(context.KeyId);
        var result = new byte[Aes.GetKeyWrapPaddedLength(SecretKey.Size)];
        dataKey.Read((aes, result), static (bytes, state) => state.aes.EncryptKeyWrapPadded(bytes, state.result));
        return Task.FromResult(result);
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
        using var aes = CreateAes(context.KeyId);
        if (wrappedKey.Length != Aes.GetKeyWrapPaddedLength(SecretKey.Size))
        {
            throw Rejected();
        }

        Span<byte> dataKey = stackalloc byte[wrappedKey.Length];
        try
        {
            var written = aes.DecryptKeyWrapPadded(wrappedKey.Span, dataKey);
            destination.Import(dataKey[..written]);
            return Task.CompletedTask;
        }
        catch (Exception exception) when (exception is CryptographicException or ArgumentException)
        {
            throw Rejected();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    private static KeyProviderException Rejected() =>
        new(KeyshiftErrorCode.ProviderRejected, "тестовый KMS отклонил обёртку.");

    private Aes CreateAes(string keyId)
    {
        if (!_keys.TryGetValue(keyId, out var key))
        {
            throw new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "ключ недоступен в тестовом KMS.");
        }

        var aes = Aes.Create();
        aes.SetKey(key);
        return aes;
    }
}
