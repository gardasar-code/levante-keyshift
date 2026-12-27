using System.Text;

namespace Levante.Keyshift.Policies;

/// <summary>Route after tenant substitution.</summary>
internal sealed record ResolvedRoute(IKeyWrappingProvider Provider, string KeyId, int AlgorithmId)
{
    public bool Matches(ReadOnlySpan<byte> providerId, ReadOnlySpan<byte> keyId, int algorithmId) =>
        AlgorithmId == algorithmId
        && Ascii.Equals(providerId, Provider.ProviderId)
        && Ascii.Equals(keyId, KeyId);

    /// <summary>Returns a constant string: key names must not appear in logs.</summary>
    public override string ToString() => nameof(ResolvedRoute);
}

/// <summary>Policy route. The key name may depend on the tenant.</summary>
internal sealed class KeyRoute(IKeyWrappingProvider provider, string keyId, int algorithmId)
{
    public const string TenantMarker = TenantTemplate.Marker;

    private readonly ResolvedRoute? _fixed = IsTemplate(keyId) ? null : new ResolvedRoute(provider, keyId, algorithmId);

    /// <remarks>The name is checked after this call, and a null in a JSON file gets here in spite of the declared type.</remarks>
    public static bool IsTemplate(string? keyId) => keyId?.Contains(TenantMarker, StringComparison.Ordinal) == true;

    /// <inheritdoc cref="IsTemplate"/>
    public static string Substitute(string? keyId, Guid tenantId) =>
        keyId?.Replace(TenantMarker, tenantId.ToString("N"), StringComparison.Ordinal) ?? "";

    public ResolvedRoute Resolve(Guid tenantId) =>
        _fixed ?? new ResolvedRoute(provider, Substitute(keyId, tenantId), algorithmId);
}
