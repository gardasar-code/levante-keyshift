namespace Levante.Keyshift;

/// <summary>Настройки SDK. Секция конфигурации обычно называется <c>Keyshift</c>.</summary>
public sealed class KeyshiftOptions
{
    /// <summary>Режимы провайдеров по их <c>ProviderId</c>. Не указанный здесь провайдер работает на чтение и запись.</summary>
    public IDictionary<string, ProviderModeOptions> Providers { get; } =
        new Dictionary<string, ProviderModeOptions>(StringComparer.Ordinal);

    /// <summary>Политики, не больше одной на <see cref="PolicyOptions.Purpose"/>.</summary>
    public IList<PolicyOptions> Policies { get; } = [];
}

/// <summary>Режим провайдера.</summary>
public sealed class ProviderModeOptions
{
    /// <summary>Вторая линия защиты: маршрут записи на провайдер в режиме чтения считается ошибкой конфигурации.</summary>
    public ProviderMode Mode { get; set; } = ProviderMode.ReadWrite;
}

/// <summary>Режим использования провайдера.</summary>
public enum ProviderMode
{
    /// <summary>Чтение и запись.</summary>
    ReadWrite = 0,

    /// <summary>Только чтение ранее записанных данных.</summary>
    ReadOnly = 1,
}

/// <summary>Политика для одного назначения данных.</summary>
public sealed class PolicyOptions
{
    /// <summary>Назначение. Сравнивается с <see cref="EncryptionContext.Purpose"/> побайтно.</summary>
    public string Purpose { get; set; } = string.Empty;

    /// <summary>Допустимые арендаторы.</summary>
    public TenantOptions Tenants { get; set; } = new();

    /// <summary>Наибольшая длина открытых данных при записи. Не больше <see cref="EnvelopeFormat.MaxPlaintextSize"/>.</summary>
    public int MaxPlaintextSize { get; set; } = EnvelopeFormat.MaxPlaintextSize;

    /// <summary>Единственный маршрут записи. Чтение по нему всегда разрешено.</summary>
    public RouteOptions? Write { get; set; }

    /// <summary>Дополнительные маршруты чтения.</summary>
    public IList<RouteOptions> Read { get; } = [];
}

/// <summary>Правило допуска арендаторов.</summary>
public sealed class TenantOptions
{
    /// <summary>Режим.</summary>
    public TenantMode Mode { get; set; } = TenantMode.Any;

    /// <summary>Разрешённые арендаторы для <see cref="TenantMode.List"/>.</summary>
    public IList<Guid> Allowed { get; } = [];
}

/// <summary>Режим допуска арендаторов.</summary>
public enum TenantMode
{
    /// <summary>Любой арендатор, общий ключ.</summary>
    Any = 0,

    /// <summary>Только перечисленные арендаторы, общий ключ.</summary>
    List = 1,

    /// <summary>Любой арендатор, отдельный ключ: <see cref="RouteOptions.KeyId"/> записи содержит <c>{tenant}</c>.</summary>
    KeyTemplate = 2,
}

/// <summary>Маршрут к ключу. Сравнивается с контейнером целиком.</summary>
public sealed class RouteOptions
{
    /// <summary>Имя зарегистрированного провайдера.</summary>
    public string ProviderId { get; set; } = string.Empty;

    /// <summary>
    /// Логическое имя ключа. Маркер <c>{tenant}</c> заменяется TenantId в виде 32 шестнадцатеричных цифр.
    /// </summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Алгоритм данных. V1 поддерживает только <see cref="EnvelopeFormat.Aes256Gcm"/>.</summary>
    public int AlgorithmId { get; set; } = EnvelopeFormat.Aes256Gcm;
}
