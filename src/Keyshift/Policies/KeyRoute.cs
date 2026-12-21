using System.Text;

namespace Levante.Keyshift.Policies;

/// <summary>Маршрут после подстановки арендатора.</summary>
internal sealed record ResolvedRoute(IKeyWrappingProvider Provider, string KeyId, int AlgorithmId)
{
    public bool Matches(ReadOnlySpan<byte> providerId, ReadOnlySpan<byte> keyId, int algorithmId) =>
        AlgorithmId == algorithmId
        && Ascii.Equals(providerId, Provider.ProviderId)
        && Ascii.Equals(keyId, KeyId);

    /// <summary>Возвращает постоянную строку: имена ключей не должны попадать в журналы.</summary>
    public override string ToString() => nameof(ResolvedRoute);
}

/// <summary>Маршрут политики. Имя ключа может зависеть от арендатора.</summary>
internal sealed class KeyRoute(IKeyWrappingProvider provider, string keyId, int algorithmId)
{
    public const string TenantMarker = "{tenant}";

    private readonly ResolvedRoute? _fixed = IsTemplate(keyId) ? null : new ResolvedRoute(provider, keyId, algorithmId);

    public static bool IsTemplate(string keyId) => keyId.Contains(TenantMarker, StringComparison.Ordinal);

    public static string Substitute(string keyId, Guid tenantId) =>
        keyId.Replace(TenantMarker, tenantId.ToString("N"), StringComparison.Ordinal);

    public ResolvedRoute Resolve(Guid tenantId) =>
        _fixed ?? new ResolvedRoute(provider, Substitute(keyId, tenantId), algorithmId);
}
