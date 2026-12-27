using System.Buffers;

namespace Levante.Keyshift.Policies;

/// <summary>Comparison of logical key names, each either exact or with one tenant marker. Compiled into the packages that need it.</summary>
internal static class TenantTemplate
{
    public const string Marker = "{tenant}";

    /// <summary>Length of the tenant in a name.</summary>
    public const int TenantLength = 32;

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdef");

    /// <summary>Tells whether two names can mean the same key for some pair of tenants.</summary>
    public static bool CanMeet(string keyId, string otherKeyId) => (keyId.Split(Marker), otherKeyId.Split(Marker)) switch
    {
        ([var prefix, var suffix], [var otherPrefix, var otherSuffix]) => Overlaps(prefix, suffix, otherPrefix, otherSuffix),
        ([var prefix, var suffix], [_]) => Matches(otherKeyId, prefix, suffix),
        ([_], [var prefix, var suffix]) => Matches(keyId, prefix, suffix),
        _ => string.Equals(keyId, otherKeyId, StringComparison.Ordinal),
    };

    /// <summary>Tells whether an exact name fits a template.</summary>
    public static bool Matches(string keyId, string prefix, string suffix) =>
        keyId.Length == prefix.Length + TenantLength + suffix.Length
        && keyId.StartsWith(prefix, StringComparison.Ordinal)
        && keyId.EndsWith(suffix, StringComparison.Ordinal)
        && !keyId.AsSpan(prefix.Length, TenantLength).ContainsAnyExcept(HexDigits);

    /// <summary>
    /// Tells whether two templates give the same name for some pair of tenants. The markers may be shifted: the extra
    /// characters of one template then have to be digits of the tenant in the other, and what both templates spell out must be equal.
    /// </summary>
    public static bool Overlaps(string prefix, string suffix, string otherPrefix, string otherSuffix)
    {
        if (prefix.Length > otherPrefix.Length)
        {
            return Overlaps(otherPrefix, otherSuffix, prefix, suffix);
        }

        if (prefix.Length + suffix.Length != otherPrefix.Length + otherSuffix.Length
            || !otherPrefix.StartsWith(prefix, StringComparison.Ordinal)
            || !suffix.EndsWith(otherSuffix, StringComparison.Ordinal))
        {
            return false;
        }

        // The name between the two common ends. In one template the tenant comes first here, in the other it comes last.
        var shift = otherPrefix.Length - prefix.Length;
        var digits = Math.Min(shift, TenantLength);
        var otherText = otherPrefix.AsSpan(prefix.Length);
        var text = suffix.AsSpan(0, shift);
        return !otherText[..digits].ContainsAnyExcept(HexDigits)
            && !text[^digits..].ContainsAnyExcept(HexDigits)
            && otherText[digits..].SequenceEqual(text[..^digits]);
    }
}
