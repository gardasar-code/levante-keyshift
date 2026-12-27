using System.Buffers;
using System.Security.Cryptography;
using System.Text;

namespace Levante.Keyshift.Samples.PartnerExport;

/// <summary>Public key of the partner, compared with the fingerprint confirmed over another channel.</summary>
internal sealed class PartnerRecipient
{
    // Only the hybrid type, ML-KEM-768 with X25519. A name such as age1yubikey1... would start another program.
    private const string Prefix = "age1pq1";
    private static readonly SearchValues<char> Allowed = SearchValues.Create("023456789acdefghjklmnpqrstuvwxyz");

    private PartnerRecipient(string value) => Value = value;

    public string Value { get; }

    /// <param name="value">Contents of the file from the partner: one line with the key.</param>
    /// <param name="fingerprint">SHA-256 of the key in hex.</param>
    /// <exception cref="ArgumentException">The key has another type or another fingerprint.</exception>
    public static PartnerRecipient Create(string value, string fingerprint)
    {
        var key = value.Trim();
        if (!key.StartsWith(Prefix, StringComparison.Ordinal) || key.AsSpan(Prefix.Length).ContainsAnyExcept(Allowed))
        {
            throw new ArgumentException("One post-quantum key age1pq1... is expected.", nameof(value));
        }

        return string.Equals(GetFingerprint(key), fingerprint, StringComparison.OrdinalIgnoreCase)
            ? new PartnerRecipient(key)
            : throw new ArgumentException("The key differs from the one confirmed with the partner.", nameof(value));
    }

    public static string GetFingerprint(string key) => Convert.ToHexStringLower(SHA256.HashData(Encoding.ASCII.GetBytes(key)));
}
