using System.Globalization;

namespace Levante.Keyshift.Vault;

/// <summary>Information that Transit writes in the open part of a wrapped key.</summary>
public static class VaultTransitCiphertext
{
    /// <summary>
    /// Reads the number of the Transit key version from a wrapped key <c>vault:vN:…</c> without a KMS call, for example to select the
    /// records that are still on an old version after a rotation.
    /// </summary>
    /// <param name="wrappedKey">Wrapped key from an envelope.</param>
    /// <param name="version">Version number, from 1. Zero if the method returns <see langword="false"/>.</param>
    /// <returns>
    /// <see langword="false"/> if this is not a Transit ciphertext or its version is not a number from 1 to
    /// <see cref="int.MaxValue"/> without leading zeros. Send such a record to the migrator, do not skip it.
    /// </returns>
    /// <remarks>
    /// The value is not authenticated: whoever can change the record can change it. Only a full pass of the migration shows that an old
    /// version is no longer needed. Compare versions only within one provider and key.
    /// </remarks>
    public static bool TryReadUnverifiedKeyVersion(ReadOnlySpan<byte> wrappedKey, out int version)
    {
        version = 0;
        if (!TransitJson.IsWrappedKey(wrappedKey))
        {
            return false;
        }

        var digits = TransitJson.GetVersion(wrappedKey);
        return digits[0] != (byte)'0' && int.TryParse(digits, NumberStyles.None, CultureInfo.InvariantCulture, out version);
    }
}
