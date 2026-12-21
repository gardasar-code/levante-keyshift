namespace Levante.Keyshift;

/// <summary>Причина отказа. Числовое значение входит в сообщение исключения как <c>LKS####</c>.</summary>
public enum KeyshiftErrorCode
{
    /// <summary>Код не задан. SDK это значение не использует.</summary>
    None = 0,

    /// <summary>Данные не являются корректным контейнером.</summary>
    InvalidEnvelope = 1001,

    /// <summary>Версия формата или алгоритм не поддерживаются этой сборкой.</summary>
    UnsupportedFormat = 1002,

    /// <summary>Данные изменены либо контекст или ключ не соответствуют контейнеру.</summary>
    AuthenticationFailed = 1003,

    /// <summary>Политика запрещает операцию или маршрут.</summary>
    PolicyViolation = 2001,

    /// <summary>Ключ отсутствует или недоступен. Причины намеренно не различаются.</summary>
    KeyUnavailable = 3001,

    /// <summary>KMS недоступен.</summary>
    ProviderUnavailable = 3002,

    /// <summary>KMS не ответил за отведённое время.</summary>
    ProviderTimeout = 3003,

    /// <summary>KMS отклонил запрос или вернул некорректный ответ.</summary>
    ProviderRejected = 3004,

    /// <summary>Локальная очередь обращений к KMS переполнена.</summary>
    Overloaded = 4001,
}
