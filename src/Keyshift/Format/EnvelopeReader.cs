namespace Levante.Keyshift.Format;

/// <summary>
/// Строгий ридер Wire v1. Не выделяет память и, в отличие от обычного парсера protobuf, отклоняет дубликаты,
/// неизвестные поля и неминимальные varint.
/// </summary>
internal static class EnvelopeReader
{
    private const int WireVarint = 0;
    private const int WireLengthDelimited = 2;
    private const int MaxVarintSize = 5;

    /// <summary>Обязательны все поля, кроме 7 (ciphertext). Бит соответствует номеру поля.</summary>
    private const int RequiredFields = 0b11_0111_1110;

    /// <exception cref="EnvelopeFormatException">Контейнер некорректен или не поддерживается.</exception>
    public static EnvelopeLayout Read(ReadOnlySpan<byte> envelope)
    {
        if (envelope.Length > EnvelopeFormat.MaxEnvelopeSize)
        {
            throw Invalid("контейнер больше 17 MiB");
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
                throw Invalid("неизвестное поле");
            }

            var bit = 1 << (int)field;
            if ((seen & bit) != 0)
            {
                throw Invalid("поле повторяется");
            }

            seen |= bit;
            if ((header & 7) != (field <= 2 ? WireVarint : WireLengthDelimited))
            {
                throw Invalid("неверный тип поля");
            }

            switch (field)
            {
                case 1:
                    version = ReadVarint(envelope, ref position);
                    break;
                case 2:
                    algorithm = ReadVarint(envelope, ref position);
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

        // Версия и алгоритм проверяются раньше полноты: у будущей версии набор полей может быть другим.
        if (version != 0 && version != EnvelopeFormat.FormatVersion)
        {
            throw Unsupported("версия формата не поддерживается");
        }

        if (algorithm is not (0 or EnvelopeFormat.Aes256Gcm))
        {
            throw Unsupported("алгоритм не поддерживается");
        }

        // Явно записанный ноль неотличим по смыслу от отсутствия поля в proto3 и тоже отклоняется.
        if ((seen & RequiredFields) != RequiredFields || version == 0 || algorithm == 0)
        {
            throw Invalid("нет обязательного поля");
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
            ? Unsupported("версия контейнера не поддерживается")
            : Invalid("нет сигнатуры контейнера");
    }

    private static uint ReadVarint(ReadOnlySpan<byte> envelope, ref int position)
    {
        ulong value = 0;
        for (var index = 0; index < MaxVarintSize; index++)
        {
            if (position >= envelope.Length)
            {
                throw Invalid("контейнер оборван");
            }

            var current = envelope[position++];
            value |= (ulong)(current & 0x7F) << (7 * index);
            if ((current & 0x80) != 0)
            {
                continue;
            }

            if (index > 0 && current == 0)
            {
                throw Invalid("число записано в неминимальной форме");
            }

            return value <= uint.MaxValue ? (uint)value : throw Invalid("число больше uint32");
        }

        throw Invalid("число длиннее 5 байт");
    }

    private static Range ReadBytes(ReadOnlySpan<byte> envelope, ref int position, int minimum, int maximum)
    {
        var length = ReadVarint(envelope, ref position);
        if (length < (uint)minimum || length > (uint)maximum)
        {
            throw Invalid("недопустимая длина поля");
        }

        if (length > (uint)(envelope.Length - position))
        {
            throw Invalid("контейнер оборван");
        }

        var start = position;
        position += (int)length;
        return start..position;
    }

    private static Range ReadId(ReadOnlySpan<byte> envelope, ref int position)
    {
        var range = ReadBytes(envelope, ref position, 1, EnvelopeFormat.MaxIdSize);
        return EnvelopeFormat.IsValidId(envelope[range]) ? range : throw Invalid("недопустимое имя маршрута");
    }

    private static EnvelopeFormatException Invalid(string reason) =>
        new(KeyshiftErrorCode.InvalidEnvelope, $"некорректный контейнер: {reason}.");

    private static EnvelopeFormatException Unsupported(string reason) =>
        new(KeyshiftErrorCode.UnsupportedFormat, $"{reason}.");
}
