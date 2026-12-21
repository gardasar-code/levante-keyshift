using System.Buffers;
using System.Collections.Frozen;

namespace Levante.Keyshift.Vault;

/// <summary>Ключ Transit, выбранный по логическому имени.</summary>
internal readonly record struct TransitKey(string Name, bool ContextBinding);

/// <summary>Сопоставляет логические имена ключам Transit. Имя из контейнера само по себе в URL не попадает.</summary>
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

    /// <exception cref="KeyProviderException">Ключ не описан в настройках. Обращения к серверу не было.</exception>
    public TransitKey Get(string keyId)
    {
        if (_exact.TryGetValue(keyId, out var key))
        {
            return key;
        }

        foreach (var (prefix, suffix, options) in _templates)
        {
            if (keyId.Length != prefix.Length + TenantLength + suffix.Length
                || !keyId.StartsWith(prefix, StringComparison.Ordinal)
                || !keyId.EndsWith(suffix, StringComparison.Ordinal))
            {
                continue;
            }

            var tenant = keyId.AsSpan(prefix.Length, TenantLength);
            if (!tenant.ContainsAnyExcept(HexDigits))
            {
                return new TransitKey(
                    options.TransitKeyName.Replace(
                        VaultTransitOptionsValidator.TenantMarker, tenant.ToString(), StringComparison.Ordinal),
                    options.ContextBinding);
            }
        }

        throw new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "ключ не описан в настройках провайдера.");
    }
}
