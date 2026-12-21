using System.Globalization;
using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>
/// Базовый тип всех отказов SDK. Сообщение начинается с кода <c>LKS####</c> и не содержит ключей, токенов и
/// значений контекста.
/// </summary>
public abstract class KeyshiftException : CryptographicException
{
    /// <summary>Создаёт исключение.</summary>
    /// <param name="code">Причина отказа.</param>
    /// <param name="message">Описание без секретов и значений контекста.</param>
    /// <param name="isTransient">Имеет ли смысл повторить операцию позже.</param>
    /// <param name="innerException">Исходное исключение.</param>
    protected KeyshiftException(
        KeyshiftErrorCode code, string message, bool isTransient = false, Exception? innerException = null)
        : base(string.Create(CultureInfo.InvariantCulture, $"LKS{(int)code:D4}: {message}"), innerException)
    {
        Code = code;
        IsTransient = isTransient;
    }

    /// <summary>Причина отказа.</summary>
    public KeyshiftErrorCode Code { get; }

    /// <summary>Имеет ли смысл повторить операцию позже. SDK уже исчерпал собственные повторы.</summary>
    public bool IsTransient { get; }
}

/// <summary>Контейнер повреждён или имеет неподдерживаемый формат.</summary>
/// <param name="code"><see cref="KeyshiftErrorCode.InvalidEnvelope"/> или <see cref="KeyshiftErrorCode.UnsupportedFormat"/>.</param>
/// <param name="message">Описание без секретов.</param>
public sealed class EnvelopeFormatException(KeyshiftErrorCode code, string message)
    : KeyshiftException(code, message);

/// <summary>Проверка подлинности не пройдена: данные изменены либо контекст или ключ другие.</summary>
/// <param name="message">Описание без секретов.</param>
public sealed class EnvelopeAuthenticationException(string message)
    : KeyshiftException(KeyshiftErrorCode.AuthenticationFailed, message);

/// <summary>Операция запрещена политикой. Обращения к KMS не было.</summary>
/// <param name="message">Описание без секретов.</param>
public sealed class KeyshiftPolicyException(string message)
    : KeyshiftException(KeyshiftErrorCode.PolicyViolation, message);

/// <summary>Отказ провайдера ключей. Это исключение бросают реализации <see cref="IKeyWrappingProvider"/>.</summary>
/// <param name="code">Один из кодов <c>30##</c>.</param>
/// <param name="message">Описание без имён ключей, адресов и токенов.</param>
/// <param name="isTransient">Имеет ли смысл повторить операцию позже.</param>
/// <param name="innerException">Исходное исключение. Не должно содержать секретов.</param>
public sealed class KeyProviderException(
    KeyshiftErrorCode code, string message, bool isTransient = false, Exception? innerException = null)
    : KeyshiftException(code, message, isTransient, innerException);

/// <summary>Локальный ограничитель нагрузки отклонил обращение к KMS.</summary>
/// <param name="message">Описание без секретов.</param>
public sealed class KeyshiftOverloadedException(string message)
    : KeyshiftException(KeyshiftErrorCode.Overloaded, message, isTransient: true);
