using System.Diagnostics.CodeAnalysis;
using System.Text;

namespace Levante.Keyshift;

/// <summary>
/// Trusted operation context. It is cryptographically bound to the data: a container can be read only with the same
/// context it was written with.
/// </summary>
/// <remarks>
/// The SDK does not perform authorization: the application must obtain the context from a trusted source. Strings
/// are not normalized, so the composed and decomposed forms of one Unicode character produce different contexts.
/// </remarks>
public readonly record struct EncryptionContext
{
    /// <summary>Maximum length of <see cref="Purpose"/> and <see cref="ResourceId"/> in UTF-8 bytes.</summary>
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

    /// <summary>Tenant identifier.</summary>
    public Guid TenantId { get; }

    /// <summary>Data purpose. Selects the policy.</summary>
    public string Purpose => _purpose ?? string.Empty;

    /// <summary>Stable object identifier.</summary>
    public string ResourceId => _resourceId ?? string.Empty;

    /// <summary>Returns <see langword="false"/> for a default value created bypassing the factory.</summary>
    public bool IsValid => _purpose is not null;

    /// <summary>Creates a context.</summary>
    /// <param name="tenantId">Tenant, not <see cref="Guid.Empty"/>.</param>
    /// <param name="purpose">Purpose, 1–256 bytes of UTF-8.</param>
    /// <param name="resourceId">Object identifier, 1–256 bytes of UTF-8.</param>
    /// <exception cref="ArgumentException">An argument fails validation. The message contains no values.</exception>
    public static EncryptionContext Create(Guid tenantId, string purpose, string resourceId)
    {
        if (tenantId == Guid.Empty)
        {
            throw new ArgumentException("LKS5001: tenant identifier must not be empty.", nameof(tenantId));
        }

        if (!IsValidText(purpose))
        {
            throw new ArgumentException(
                "LKS5002: purpose must be 1 to 256 bytes of valid UTF-8.", nameof(purpose));
        }

        return IsValidText(resourceId)
            ? new EncryptionContext(tenantId, purpose, resourceId)
            : throw new ArgumentException(
                "LKS5003: object identifier must be 1 to 256 bytes of valid UTF-8.",
                nameof(resourceId));
    }

    /// <summary>Creates a context without throwing.</summary>
    /// <param name="tenantId">Tenant, not <see cref="Guid.Empty"/>.</param>
    /// <param name="purpose">Purpose, 1–256 bytes of UTF-8.</param>
    /// <param name="resourceId">Object identifier, 1–256 bytes of UTF-8.</param>
    /// <param name="context">The created context or the default value.</param>
    /// <returns><see langword="true"/> if all values are valid.</returns>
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

    /// <summary>Returns a constant string: context values must not reach logs.</summary>
    public override string ToString() => nameof(EncryptionContext);

    internal static int GetByteCount(string text) => StrictUtf8.GetByteCount(text);

    internal static int GetBytes(string text, Span<byte> destination) => StrictUtf8.GetBytes(text, destination);

    private static bool IsValidText([NotNullWhen(true)] string? text)
    {
        // Each UTF-16 character takes at least one byte, so long strings are rejected without encoding.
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
