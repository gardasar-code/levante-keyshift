using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Levante.Keyshift;

/// <summary>
/// Доверенный контекст операции. Криптографически связан с данными: прочитать контейнер можно только с тем же
/// контекстом, с которым он был записан.
/// </summary>
/// <remarks>
/// SDK не выполняет авторизацию: приложение обязано получить контекст из доверенного источника. Строки не
/// нормализуются, поэтому составная и разложенная формы одного символа Unicode образуют разные контексты.
/// </remarks>
public readonly record struct EncryptionContext
{
    /// <summary>Наибольшая длина <see cref="Purpose"/> и <see cref="ResourceId"/> в байтах UTF-8.</summary>
    public const int MaxTextBytes = 256;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    private readonly string? _purpose;
    private readonly string? _resourceId;

    private EncryptionContext(Guid tenantId, string purpose, string resourceId)
    {
        TenantId = tenantId;
        _purpose = purpose;
        _resourceId = resourceId;
    }

    /// <summary>Идентификатор арендатора.</summary>
    public Guid TenantId { get; }

    /// <summary>Назначение данных. По нему выбирается политика.</summary>
    public string Purpose => _purpose ?? string.Empty;

    /// <summary>Стабильный идентификатор объекта.</summary>
    public string ResourceId => _resourceId ?? string.Empty;

    /// <summary>Возвращает <see langword="false"/> для значения по умолчанию, созданного в обход фабрики.</summary>
    public bool IsValid => _purpose is not null;

    /// <summary>Создаёт контекст.</summary>
    /// <param name="tenantId">Арендатор, не <see cref="Guid.Empty"/>.</param>
    /// <param name="purpose">Назначение, 1–256 байт UTF-8.</param>
    /// <param name="resourceId">Идентификатор объекта, 1–256 байт UTF-8.</param>
    /// <exception cref="ArgumentException">Аргумент не проходит проверку. Сообщение не содержит значений.</exception>
    public static EncryptionContext Create(Guid tenantId, string purpose, string resourceId)
    {
        if (tenantId == Guid.Empty)
        {
            throw new ArgumentException("LKS5001: идентификатор арендатора не может быть пустым.", nameof(tenantId));
        }

        if (!IsValidText(purpose))
        {
            throw new ArgumentException(
                "LKS5002: назначение должно занимать от 1 до 256 байт корректного UTF-8.", nameof(purpose));
        }

        return IsValidText(resourceId)
            ? new EncryptionContext(tenantId, purpose, resourceId)
            : throw new ArgumentException(
                "LKS5003: идентификатор объекта должен занимать от 1 до 256 байт корректного UTF-8.",
                nameof(resourceId));
    }

    /// <summary>Создаёт контекст без исключений.</summary>
    /// <param name="tenantId">Арендатор, не <see cref="Guid.Empty"/>.</param>
    /// <param name="purpose">Назначение, 1–256 байт UTF-8.</param>
    /// <param name="resourceId">Идентификатор объекта, 1–256 байт UTF-8.</param>
    /// <param name="context">Созданный контекст или значение по умолчанию.</param>
    /// <returns><see langword="true"/>, если все значения корректны.</returns>
    public static bool TryCreate(
        Guid tenantId,
        [NotNullWhen(true)] string? purpose,
        [NotNullWhen(true)] string? resourceId,
        out EncryptionContext context)
    {
        if (tenantId == Guid.Empty || !IsValidText(purpose) || !IsValidText(resourceId))
        {
            context = default;
            return false;
        }

        context = new EncryptionContext(tenantId, purpose, resourceId);
        return true;
    }

    /// <summary>Возвращает постоянную строку: значения контекста не должны попадать в журналы.</summary>
    public override string ToString() => nameof(EncryptionContext);

    internal static int GetByteCount(string text) => StrictUtf8.GetByteCount(text);

    internal static int GetBytes(string text, Span<byte> destination) => StrictUtf8.GetBytes(text, destination);

    private static bool IsValidText([NotNullWhen(true)] string? text)
    {
        // Каждый символ UTF-16 занимает не меньше одного байта, поэтому длинные строки отсекаются без кодирования.
        if (text is not { Length: > 0 and <= MaxTextBytes })
        {
            return false;
        }

        try
        {
            return GetByteCount(text) <= MaxTextBytes;
        }
        catch (EncoderFallbackException)
        {
            return false;
        }
    }
}
