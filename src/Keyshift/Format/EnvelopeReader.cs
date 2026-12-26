namespace Levante.Keyshift.Format;

/// <summary>
/// Strict Wire v1 reader. Does not allocate and, unlike a regular protobuf parser, rejects duplicates,
/// unknown fields, and non-minimal varints.
/// </summary>
internal static class EnvelopeReader
{
    private const int WireVarint = 0;
    private const int WireLengthDelimited = 2;
    private const int MaxVarintSize = 5;

    /// <summary>All fields except 7 (ciphertext) are required. The bit corresponds to the field number.</summary>
    private const int RequiredFields = 0b11_0111_1110;

    /// <exception cref="EnvelopeFormatException">The envelope is invalid or not supported.</exception>
    public static EnvelopeLayout Read(ReadOnlySpan<byte> envelope)
    {
        if (envelope.Length > EnvelopeFormat.MaxEnvelopeSize)
        {
            throw Invalid("envelope is larger than 17 MiB");
        }

        ReadPrefix(envelope);

        uint version = 0;
        uint algorithm = 0;
        Range provider = default, key = default, wrapped = default, nonce = default, ciphertext = default;
        Range tag = default, commitment = default;
        var seen = 0;
        var position = EnvelopeFormat.Prefix.Length;

        while (position < envelope.Length)
        {
            var header = ReadVarint(envelope, ref position);
            var field = header >> 3;
            if (field is 0 or > 9)
            {
                throw Invalid("unknown field");
            }

            var bit = 1 << (int)field;
            if ((seen & bit) != 0)
            {
                throw Invalid("duplicate field");
            }

            seen |= bit;
            if ((header & 7) != (field <= 2 ? WireVarint : WireLengthDelimited))
            {
                throw Invalid("wrong field type");
            }

            switch (field)
            {
                case 1:
                    version = ReadVarint(envelope, ref position);

                    // At once: the other fields of a future version may look broken here, and it must not be reported as damage.
                    if (version is not (0 or EnvelopeFormat.FormatVersion))
                    {
                        throw Unsupported("format version is not supported");
                    }

                    break;
                case 2:
                    algorithm = ReadVarint(envelope, ref position);
                    if (algorithm != 0 && !EnvelopeFormat.IsKnownAlgorithm(algorithm))
                    {
                        throw Unsupported("algorithm is not supported");
                    }

                    break;
                case 3:
                    provider = ReadId(envelope, ref position);
                    break;
                case 4:
                    key = ReadId(envelope, ref position);
                    break;
                case 5:
                    wrapped = ReadBytes(envelope, ref position, 1, EnvelopeFormat.MaxWrappedKeySize);
                    break;
                case 6:
                    nonce = ReadBytes(envelope, ref position, EnvelopeFormat.NonceSize, EnvelopeFormat.NonceSize);
                    break;
                case 7:
                    ciphertext = ReadBytes(envelope, ref position, 0, EnvelopeFormat.MaxPlaintextSize);
                    break;
                case 8:
                    tag = ReadBytes(envelope, ref position, EnvelopeFormat.TagSize, EnvelopeFormat.TagSize);
                    break;
                default:
                    commitment = ReadBytes(
                        envelope, ref position, EnvelopeFormat.CommitmentSize, EnvelopeFormat.CommitmentSize);
                    break;
            }
        }

        // An explicitly written zero is semantically indistinguishable from an absent field in proto3 and is rejected too.
        if ((seen & RequiredFields) != RequiredFields || version == 0 || algorithm == 0)
        {
            throw Invalid("required field is missing");
        }

        return new EnvelopeLayout((int)algorithm, provider, key, wrapped, nonce, ciphertext, tag, commitment);
    }

    private static void ReadPrefix(ReadOnlySpan<byte> envelope)
    {
        var prefix = EnvelopeFormat.Prefix;
        if (EnvelopeFormat.IsEnvelope(envelope))
        {
            return;
        }

        throw envelope.Length >= prefix.Length && envelope.StartsWith(prefix[..2])
            ? Unsupported("envelope version is not supported")
            : Invalid("envelope signature is missing");
    }

    private static uint ReadVarint(ReadOnlySpan<byte> envelope, ref int position)
    {
        ulong value = 0;
        for (var index = 0; index < MaxVarintSize; index++)
        {
            if (position >= envelope.Length)
            {
                throw Invalid("envelope is truncated");
            }

            var current = envelope[position++];
            value |= (ulong)(current & 0x7F) << (7 * index);
            if ((current & 0x80) != 0)
            {
                continue;
            }

            if (index > 0 && current == 0)
            {
                throw Invalid("number is encoded in non-minimal form");
            }

            return value <= uint.MaxValue ? (uint)value : throw Invalid("number exceeds uint32");
        }

        throw Invalid("number is longer than 5 bytes");
    }

    private static Range ReadBytes(ReadOnlySpan<byte> envelope, ref int position, int minimum, int maximum)
    {
        var length = ReadVarint(envelope, ref position);
        if (length < (uint)minimum || length > (uint)maximum)
        {
            throw Invalid("invalid field length");
        }

        if (length > (uint)(envelope.Length - position))
        {
            throw Invalid("envelope is truncated");
        }

        var start = position;
        position += (int)length;
        return start..position;
    }

    private static Range ReadId(ReadOnlySpan<byte> envelope, ref int position)
    {
        var range = ReadBytes(envelope, ref position, 1, EnvelopeFormat.MaxIdSize);
        return EnvelopeFormat.IsValidId(envelope[range]) ? range : throw Invalid("invalid route name");
    }

    private static EnvelopeFormatException Invalid(string reason) =>
        new(KeyshiftErrorCode.InvalidEnvelope, $"invalid envelope: {reason}.");

    private static EnvelopeFormatException Unsupported(string reason) =>
        new(KeyshiftErrorCode.UnsupportedFormat, $"{reason}.");
}
