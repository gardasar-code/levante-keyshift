using System.Buffers;
using System.Collections.Frozen;

namespace Levante.Keyshift.Vault;

/// <summary>Transit key selected by logical name.</summary>
internal readonly record struct TransitKey(string Name, bool ContextBinding);

/// <summary>Maps logical names to Transit keys. A name from the container never reaches the URL by itself.</summary>
internal sealed class TransitKeyMap
{
    private const int TenantLength = 32;

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdef");

    private readonly FrozenDictionary<string, TransitKey> _exact;
    private readonly (string Prefix, string Suffix, VaultTransitKeyOptions Key)[] _templates;

    public TransitKeyMap(IEnumerable<VaultTransitKeyOptions> keys)
    {
        var groups = keys.ToLookup(static x => x.KeyId.Contains(VaultTransitOptionsValidator.TenantMarker, StringComparison.Ordinal));
        _exact = groups[false].ToFrozenDictionary(
            static x => x.KeyId, static x => new TransitKey(x.TransitKeyName, x.ContextBinding), StringComparer.Ordinal);
        _templates =
        [
            .. groups[true].Select(static x =>
            {
                var parts = x.KeyId.Split(VaultTransitOptionsValidator.TenantMarker);
                return (parts[0], parts[1], x);
            }),
        ];
    }

    /// <exception cref="KeyProviderException">The key is not in the options. The server was not called.</exception>
    public TransitKey Get(string keyId)
    {
        if (_exact.TryGetValue(keyId, out var key))
        {
            return key;
        }

        foreach (var (prefix, suffix, options) in _templates)
        {
            if (Matches(keyId, prefix, suffix))
            {
                return new TransitKey(
                    options.TransitKeyName.Replace(
                        VaultTransitOptionsValidator.TenantMarker,
                        keyId.Substring(prefix.Length, TenantLength),
                        StringComparison.Ordinal),
                    options.ContextBinding);
            }
        }

        throw new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "the key is not configured in the provider options.");
    }

    /// <summary>Tells whether <see cref="Get"/> can find the key for at least one tenant.</summary>
    /// <param name="keyId">Name from the policy, possibly with the tenant marker.</param>
    public bool Contains(string keyId)
    {
        var parts = keyId.Split(VaultTransitOptionsValidator.TenantMarker);
        return parts is [var prefix, var suffix]
            ? _exact.Keys.Any(x => Matches(x, prefix, suffix)) || _templates.Any(x => Overlaps(prefix, suffix, x.Prefix, x.Suffix))
            : _exact.ContainsKey(keyId) || _templates.Any(x => Matches(keyId, x.Prefix, x.Suffix));
    }

    /// <summary>Tells whether both names are templates that can match the same logical name.</summary>
    public static bool Overlaps(string keyId, string otherKeyId) =>
        keyId.Split(VaultTransitOptionsValidator.TenantMarker) is [var prefix, var suffix]
        && otherKeyId.Split(VaultTransitOptionsValidator.TenantMarker) is [var otherPrefix, var otherSuffix]
        && Overlaps(prefix, suffix, otherPrefix, otherSuffix);

    private static bool Matches(string keyId, string prefix, string suffix) =>
        keyId.Length == prefix.Length + TenantLength + suffix.Length
        && keyId.StartsWith(prefix, StringComparison.Ordinal)
        && keyId.EndsWith(suffix, StringComparison.Ordinal)
        && !keyId.AsSpan(prefix.Length, TenantLength).ContainsAnyExcept(HexDigits);

    /// <summary>
    /// Tells whether two templates give the same name for some pair of tenants. The markers may be shifted: the extra
    /// characters of one template then have to be digits of the tenant in the other.
    /// </summary>
    private static bool Overlaps(string prefix, string suffix, string otherPrefix, string otherSuffix)
    {
        if (prefix.Length > otherPrefix.Length)
        {
            return Overlaps(otherPrefix, otherSuffix, prefix, suffix);
        }

        return prefix.Length + suffix.Length == otherPrefix.Length + otherSuffix.Length
            && otherPrefix.StartsWith(prefix, StringComparison.Ordinal)
            && suffix.EndsWith(otherSuffix, StringComparison.Ordinal)
            && !otherPrefix.AsSpan(prefix.Length).ContainsAnyExcept(HexDigits)
            && !suffix.AsSpan(0, suffix.Length - otherSuffix.Length).ContainsAnyExcept(HexDigits);
    }
}
