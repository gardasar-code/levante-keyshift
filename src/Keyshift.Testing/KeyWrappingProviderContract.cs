using System.Security.Cryptography;

namespace Levante.Keyshift.Testing;

/// <summary>
/// Контрактные тесты адаптера KMS. Не зависят от тестового фреймворка: каждая проверка бросает
/// <see cref="ContractViolationException"/> при нарушении.
/// </summary>
/// <param name="provider">Проверяемый адаптер.</param>
/// <param name="keyId">Существующий логический ключ.</param>
/// <param name="unknownKeyId">Логический ключ, которого в адаптере нет.</param>
public sealed class KeyWrappingProviderContract(IKeyWrappingProvider provider, string keyId, string unknownKeyId)
{
    private const int MaxWrappedKeySize = 16384;

    /// <summary>Выполняет все проверки по очереди.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    /// <exception cref="ContractViolationException">Адаптер нарушает контракт.</exception>
    public async Task VerifyAllAsync(CancellationToken cancellationToken = default)
    {
        await VerifyRoundTripAsync(cancellationToken).ConfigureAwait(false);
        await VerifyTamperedKeyIsRejectedAsync(cancellationToken).ConfigureAwait(false);
        await VerifyUnknownKeyIsRejectedAsync(cancellationToken).ConfigureAwait(false);
        await VerifyContextBindingAsync(cancellationToken).ConfigureAwait(false);
        await VerifyRewrapAsync(cancellationToken).ConfigureAwait(false);
        await VerifyCancellationAsync(cancellationToken).ConfigureAwait(false);
        await VerifyConcurrencyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Обёртка раскрывается в тот же ключ, имеет допустимую длину и не содержит открытый ключ.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyRoundTripAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var before = Copy(key);
        var wrapped = await provider.WrapAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);

        Require(wrapped is { Length: > 0 and <= MaxWrappedKeySize }, "длина обёртки должна быть от 1 до 16384 байт");
        Require(wrapped.AsSpan().IndexOf(before) < 0, "обёртка содержит открытый ключ");
        Require(key.HasValue && before.AsSpan().SequenceEqual(Copy(key)), "адаптер изменил или освободил чужой ключ");

        using var unwrapped = await UnwrapAsync(wrapped, CreateContext(1), cancellationToken).ConfigureAwait(false);
        Require(before.AsSpan().SequenceEqual(Copy(unwrapped)), "раскрыт другой ключ");
    }

    /// <summary>Изменённая обёртка отклоняется без записи ключа.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyTamperedKeyIsRejectedAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var wrapped = await provider.WrapAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);
        wrapped[^5] ^= 1;
        await RequireRejectedAsync(
            () => UnwrapAsync(wrapped, CreateContext(1), cancellationToken), "изменённая обёртка").ConfigureAwait(false);
        await RequireRejectedAsync(
            () => UnwrapAsync(new byte[] { 0 }, CreateContext(1), cancellationToken), "мусор вместо обёртки")
            .ConfigureAwait(false);
    }

    /// <summary>Неизвестный ключ отклоняется при записи и чтении.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyUnknownKeyIsRejectedAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var context = CreateContext(1);
        var unknown = context with { KeyId = unknownKeyId };
        var wrapped = await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
        await RequireRejectedAsync(() => provider.WrapAsync(key, unknown, cancellationToken), "запись неизвестным ключом")
            .ConfigureAwait(false);
        await RequireRejectedAsync(() => UnwrapAsync(wrapped, unknown, cancellationToken), "чтение неизвестным ключом")
            .ConfigureAwait(false);
    }

    /// <summary>При объявленной возможности обёртка не раскрывается с другой привязкой.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyContextBindingAsync(CancellationToken cancellationToken = default)
    {
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding))
        {
            return;
        }

        using var key = SecretKey.Generate();
        var wrapped = await provider.WrapAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);
        await RequireRejectedAsync(() => UnwrapAsync(wrapped, CreateContext(2), cancellationToken), "чужая привязка")
            .ConfigureAwait(false);
    }

    /// <summary>При объявленной возможности обновление сохраняет ключ данных, а без ротации ничего не меняет.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyRewrapAsync(CancellationToken cancellationToken = default)
    {
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            return;
        }

        using var key = SecretKey.Generate();
        var context = CreateContext(1);
        var wrapped = await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
        var result = await provider.RewrapAsync(wrapped, context, cancellationToken).ConfigureAwait(false);
        Require(!result.IsChanged, "обёртка последней версии не должна меняться, иначе миграция не идемпотентна");
        using var unwrapped = await UnwrapAsync(wrapped, context, cancellationToken).ConfigureAwait(false);
        Require(Copy(key).AsSpan().SequenceEqual(Copy(unwrapped)), "обновление изменило ключ данных");
    }

    /// <summary>Отмена вызывающего кода пробрасывается как <see cref="OperationCanceledException"/>.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyCancellationAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        await source.CancelAsync().ConfigureAwait(false);
        try
        {
            await provider.WrapAsync(key, CreateContext(1), source.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        throw new ContractViolationException("отменённая операция завершилась успешно");
    }

    /// <summary>Параллельные вызовы не смешивают ключи.</summary>
    /// <param name="cancellationToken">Отмена.</param>
    public async Task VerifyConcurrencyAsync(CancellationToken cancellationToken = default) =>
        await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => VerifyRoundTripAsync(cancellationToken))).ConfigureAwait(false);

    private static byte[] Copy(SecretKey key)
    {
        var copy = new byte[SecretKey.Size];
        key.Read(copy, static (bytes, target) => bytes.CopyTo(target));
        return copy;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new ContractViolationException(message);
        }
    }

    private static async Task RequireRejectedAsync(Func<Task> action, string scenario)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (KeyshiftException)
        {
            return;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            throw new ContractViolationException(
                $"{scenario}: ожидался KeyshiftException, получен {exception.GetType().Name}", exception);
        }

        throw new ContractViolationException($"{scenario}: операция завершилась успешно");
    }

    private WrapContext CreateContext(byte seed) => new(
        keyId,
        provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding) ? SHA256.HashData([seed]) : default);

    private async Task<SecretKey> UnwrapAsync(
        ReadOnlyMemory<byte> wrapped, WrapContext context, CancellationToken cancellationToken)
    {
        var destination = SecretKey.CreateEmpty();
        try
        {
            await provider.UnwrapAsync(wrapped, destination, context, cancellationToken).ConfigureAwait(false);
            Require(destination.HasValue, "адаптер не записал ключ");
            return destination;
        }
        catch
        {
            var isFilled = destination.HasValue;
            destination.Dispose();
            Require(!isFilled, "адаптер записал ключ и сообщил об отказе");
            throw;
        }
    }
}

/// <summary>Адаптер нарушает контракт <see cref="IKeyWrappingProvider"/>.</summary>
/// <param name="message">Описание нарушения.</param>
/// <param name="innerException">Исходное исключение.</param>
public sealed class ContractViolationException(string message, Exception? innerException = null)
    : Exception(message, innerException);
