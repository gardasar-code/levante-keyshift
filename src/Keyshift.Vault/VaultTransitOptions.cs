namespace Levante.Keyshift.Vault;

/// <summary>Подключение к одному серверу Transit. Читается один раз при старте, кроме содержимого файла токена.</summary>
public sealed class VaultTransitOptions
{
    /// <summary>Адрес сервера без пути, например <c>https://vault.example.invalid:8200</c>.</summary>
    public Uri? Address { get; set; }

    /// <summary>Путь монтирования Transit.</summary>
    public string Mount { get; set; } = "transit";

    /// <summary>Необязательный namespace, передаётся в <c>X-Vault-Namespace</c>.</summary>
    public string? Namespace { get; set; }

    /// <summary>Файл с токеном, которым управляет Vault Agent.</summary>
    public string TokenFile { get; set; } = string.Empty;

    /// <summary>Как часто проверять изменение файла токена. После ответа 403 файл перечитывается сразу.</summary>
    public TimeSpan TokenRefreshInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// PEM-файл с корневыми сертификатами. Если задан, системное хранилище не используется. Отзыв сертификатов при
    /// этом не проверяется.
    /// </summary>
    public string? CaCertificateFile { get; set; }

    /// <summary>Разрешает HTTP без TLS. Только для изолированного тестового окружения.</summary>
    public bool AllowInsecureHttp { get; set; }

    /// <summary>
    /// Разрешает обновление обёрток после ротации ключа. Включайте только у роли миграции: приложению это право не
    /// нужно.
    /// </summary>
    public bool EnableRewrap { get; set; }

    /// <summary>Соответствие логических имён ключам Transit. Ключ вне списка недоступен.</summary>
    public IList<VaultTransitKeyOptions> Keys { get; } = [];

    /// <summary>Общий дедлайн операции: очередь, все попытки и паузы между ними.</summary>
    public TimeSpan OperationTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Число повторов после 429, 502, 503, 504 и сбоя соединения.</summary>
    public int MaxRetries { get; set; } = 2;

    /// <summary>Основа экспоненциальной паузы между попытками. К паузе применяется полный jitter.</summary>
    public TimeSpan RetryBaseDelay { get; set; } = TimeSpan.FromMilliseconds(100);

    /// <summary>Наибольшее число одновременных операций.</summary>
    public int MaxConcurrency { get; set; } = 64;

    /// <summary>Длина очереди сверх <see cref="MaxConcurrency"/>. При переполнении операция сразу отклоняется.</summary>
    public int MaxQueueLength { get; set; } = 256;
}

/// <summary>Соответствие логического имени ключу Transit.</summary>
public sealed class VaultTransitKeyOptions
{
    /// <summary>Логическое имя из политики. Может содержать <c>{tenant}</c>.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Имя ключа Transit. Содержит <c>{tenant}</c> тогда же, когда и <see cref="KeyId"/>.</summary>
    public string TransitKeyName { get; set; } = string.Empty;

    /// <summary>
    /// Передавать привязку к контексту в <c>associated_data</c>. Нельзя менять для ключа, которым уже записаны данные:
    /// заведите новый <see cref="KeyId"/> и выполните миграцию.
    /// </summary>
    public bool ContextBinding { get; set; } = true;
}
