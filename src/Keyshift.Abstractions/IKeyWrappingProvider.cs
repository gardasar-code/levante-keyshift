namespace Levante.Keyshift;

/// <summary>Порт KMS: защищает ключ данных ключом, который никогда не покидает KMS.</summary>
/// <remarks>
/// <para>Реализация обязана быть потокобезопасной и сообщать об отказах через <see cref="KeyProviderException"/>
/// или <see cref="KeyshiftOverloadedException"/>. Отмена вызывающего кода пробрасывается как
/// <see cref="OperationCanceledException"/>.</para>
/// <para>Соответствие проверяют контрактные тесты из пакета <c>Levante.Keyshift.Testing</c>.</para>
/// </remarks>
public interface IKeyWrappingProvider
{
    /// <summary>Стабильное логическое имя, ASCII <c>[a-z][a-z0-9-]{0,62}</c>. Записывается в контейнер.</summary>
    string ProviderId { get; }

    /// <summary>Возможности. Не меняются за время жизни экземпляра.</summary>
    ProviderCapabilities Capabilities { get; }

    /// <summary>Оборачивает ключ данных.</summary>
    /// <param name="dataKey">Ключ данных. Принадлежит вызывающему коду.</param>
    /// <param name="context">Логический ключ и привязка к контексту.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <returns>Непрозрачная обёртка, 1–16384 байт.</returns>
    /// <exception cref="KeyshiftException">KMS отказал или недоступен.</exception>
    Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default);

    /// <summary>Раскрывает обёртку и записывает ключ в <paramref name="destination"/>.</summary>
    /// <param name="wrappedKey">Обёртка из контейнера.</param>
    /// <param name="destination">Пустой ключ, который провайдер заполняет через <see cref="SecretKey.Import"/>.</param>
    /// <param name="context">Логический ключ и привязка к контексту.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <exception cref="KeyshiftException">KMS отказал или недоступен.</exception>
    Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Переводит обёртку на последнюю версию того же ключа. Вызывается, только если объявлена возможность
    /// <see cref="ProviderCapabilities.Rewrap"/>.
    /// </summary>
    /// <param name="wrappedKey">Обёртка из контейнера.</param>
    /// <param name="context">Логический ключ и привязка к контексту.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <returns>Новая обёртка или признак того, что версия уже последняя.</returns>
    /// <exception cref="KeyshiftException">KMS отказал или недоступен.</exception>
    /// <exception cref="NotSupportedException">Провайдер не поддерживает операцию.</exception>
    Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("LKS5104: провайдер не поддерживает обновление обёртки.");
}

/// <summary>Возможности провайдера.</summary>
[Flags]
public enum ProviderCapabilities
{
    /// <summary>Только обёртывание и раскрытие.</summary>
    None = 0,

    /// <summary>Поддерживается <see cref="IKeyWrappingProvider.RewrapAsync"/>.</summary>
    Rewrap = 1,

    /// <summary>Провайдер учитывает <see cref="WrapContext.Binding"/>.</summary>
    ContextBinding = 2,

    /// <summary>Зарезервировано для пакетных операций. В V1 ядро эту возможность не использует.</summary>
    Batch = 4,
}

/// <summary>Параметры обёртывания.</summary>
/// <param name="KeyId">Логическое имя ключа, уже проверенное политикой.</param>
/// <param name="Binding">
/// Привязка к контексту: SHA-256 канонического AAD. Пусто, если провайдер не объявил
/// <see cref="ProviderCapabilities.ContextBinding"/>.
/// </param>
public readonly record struct WrapContext(string KeyId, ReadOnlyMemory<byte> Binding = default)
{
    /// <summary>Возвращает постоянную строку: имена ключей не должны попадать в журналы.</summary>
    public override string ToString() => nameof(WrapContext);
}

/// <summary>Результат обновления обёртки.</summary>
/// <param name="IsChanged"><see langword="false"/>, если обёртка уже использует последнюю версию ключа.</param>
/// <param name="WrappedKey">Новая обёртка. Пусто, если изменений нет.</param>
public readonly record struct RewrapResult(bool IsChanged, ReadOnlyMemory<byte> WrappedKey)
{
    /// <summary>Обёртка уже использует последнюю версию ключа.</summary>
    public static RewrapResult Unchanged => default;

    /// <summary>Обёртка обновлена.</summary>
    /// <param name="wrappedKey">Новая обёртка.</param>
    public static RewrapResult Changed(ReadOnlyMemory<byte> wrappedKey) => new(true, wrappedKey);
}
