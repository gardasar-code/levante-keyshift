namespace Levante.Keyshift.Format;

/// <summary>
/// Wire v1 writer. Lays out a preallocated buffer so that the nonce, ciphertext, tag, and commitment are written
/// directly to their places.
/// </summary>
internal static class EnvelopeWriter
{
    // Fields 1 and 2: tag and a one-byte value. Fields 6, 8, 9: tag, one-byte length, and data.
    private const int FixedSize =
        4 + 2 + 2 + (2 + EnvelopeFormat.NonceSize) + (2 + EnvelopeFormat.TagSize) + (2 + EnvelopeFormat.CommitmentSize);

    /// <summary>Exact envelope size.</summary>
    public static int GetSize(int providerIdLength, int keyIdLength, int wrappedKeyLength, int ciphertextLength) =>
        FixedSize
        + GetFieldSize(providerIdLength)
        + GetFieldSize(keyIdLength)
        + GetFieldSize(wrappedKeyLength)
        + (ciphertextLength == 0 ? 0 : GetFieldSize(ciphertextLength));

    /// <summary>Writes the headers, route, and wrapped key. The caller fills in the other fields by the layout.</summary>
    /// <param name="destination">Buffer of size <see cref="GetSize"/>.</param>
    /// <param name="algorithmId">Data algorithm.</param>
    /// <param name="providerId">Provider name.</param>
    /// <param name="keyId">Key name.</param>
    /// <param name="wrappedKey">Wrapped key.</param>
    /// <param name="ciphertextLength">Ciphertext length.</param>
    public static EnvelopeLayout WriteFrame(
        Span<byte> destination,
        int algorithmId,
        ReadOnlySpan<byte> providerId,
        ReadOnlySpan<byte> keyId,
        ReadOnlySpan<byte> wrappedKey,
        int ciphertextLength)
    {
        EnvelopeFormat.Prefix.CopyTo(destination);
        var position = EnvelopeFormat.Prefix.Length;
        destination[position++] = 1 << 3;
        destination[position++] = (byte)EnvelopeFormat.FormatVersion;
        destination[position++] = 2 << 3;
        destination[position++] = (byte)algorithmId;

        var provider = Reserve(destination, ref position, 3, providerId.Length);
        providerId.CopyTo(destination[provider]);
        var key = Reserve(destination, ref position, 4, keyId.Length);
        keyId.CopyTo(destination[key]);
        var wrapped = Reserve(destination, ref position, 5, wrappedKey.Length);
        wrappedKey.CopyTo(destination[wrapped]);

        var nonce = Reserve(destination, ref position, 6, EnvelopeFormat.NonceSize);
        var ciphertext = ciphertextLength == 0
            ? position..position
            : Reserve(destination, ref position, 7, ciphertextLength);
        var tag = Reserve(destination, ref position, 8, EnvelopeFormat.TagSize);
        var commitment = Reserve(destination, ref position, 9, EnvelopeFormat.CommitmentSize);

        return new EnvelopeLayout(
            algorithmId, provider, key, wrapped, nonce, ciphertext, tag, commitment);
    }

    private static int GetFieldSize(int length) => 1 + GetVarintSize(length) + length;

    private static int GetVarintSize(int value)
    {
        var size = 1;
        while ((value >>= 7) != 0)
        {
            size++;
        }

        return size;
    }

    private static Range Reserve(Span<byte> destination, ref int position, int field, int length)
    {
        destination[position++] = (byte)((field << 3) | 2);
        var rest = (uint)length;
        while (rest >= 0x80)
        {
            destination[position++] = (byte)(rest | 0x80);
            rest >>= 7;
        }

        destination[position++] = (byte)rest;
        var start = position;
        position += length;
        return start..position;
    }
}
