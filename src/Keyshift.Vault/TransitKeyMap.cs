using System.Collections.Frozen;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift.Vault;

/// <summary>Transit key selected by logical name.</summary>
internal readonly record struct TransitKey(string Name, bool ContextBinding);

/// <summary>Maps logical names to Transit keys. A name from the container never reaches the URL by itself.</summary>
internal sealed class TransitKeyMap
{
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
            if (TenantTemplate.Matches(keyId, prefix, suffix))
            {
                return new TransitKey(
                    options.TransitKeyName.Replace(
                        VaultTransitOptionsValidator.TenantMarker,
                        keyId.Substring(prefix.Length, TenantTemplate.TenantLength),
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
            ? _exact.Keys.Any(x => TenantTemplate.Matches(x, prefix, suffix)) || _templates.Any(x => TenantTemplate.Overlaps(prefix, suffix, x.Prefix, x.Suffix))
            : _exact.ContainsKey(keyId) || _templates.Any(x => TenantTemplate.Matches(keyId, x.Prefix, x.Suffix));
    }

    /// <summary>Returns the names of all Transit keys that <see cref="Get"/> can find for a name from the policy.</summary>
    /// <param name="keyId">Name from the policy, possibly with the tenant marker.</param>
    public IEnumerable<string> GetNames(string keyId)
    {
        if (keyId.Split(VaultTransitOptionsValidator.TenantMarker) is [var prefix, var suffix])
        {
            return _exact.Where(x => TenantTemplate.Matches(x.Key, prefix, suffix)).Select(static x => x.Value.Name)
                .Concat(_templates.Where(x => TenantTemplate.Overlaps(prefix, suffix, x.Prefix, x.Suffix)).Select(static x => x.Key.TransitKeyName));
        }

        return Contains(keyId) ? [Get(keyId).Name] : [];
    }

    /// <summary>Tells whether both names are templates that can match the same logical name.</summary>
    public static bool Overlaps(string keyId, string otherKeyId) =>
        keyId.Split(VaultTransitOptionsValidator.TenantMarker) is [var prefix, var suffix]
        && otherKeyId.Split(VaultTransitOptionsValidator.TenantMarker) is [var otherPrefix, var otherSuffix]
        && TenantTemplate.Overlaps(prefix, suffix, otherPrefix, otherSuffix);
}
