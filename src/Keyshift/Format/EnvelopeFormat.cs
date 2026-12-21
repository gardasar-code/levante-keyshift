namespace Levante.Keyshift;

/// <summary>Общие сведения о формате Wire v1.</summary>
public static class EnvelopeFormat
{
    /// <summary>Наибольшая длина открытых данных: 16 MiB.</summary>
    public const int MaxPlaintextSize = 16 * 1024 * 1024;

    /// <summary>Наибольшая длина контейнера: 17 MiB.</summary>
    public const int MaxEnvelopeSize = 17 * 1024 * 1024;

    /// <summary>Идентификатор алгоритма AES-256-GCM с тегом 128 бит.</summary>
    public const int Aes256Gcm = 1;

    internal const uint FormatVersion = 1;
    internal const int MaxWrappedKeySize = 16384;
    internal const int MaxIdSize = 63;
    internal const int NonceSize = 12;
    internal const int TagSize = 16;
    internal const int CommitmentSize = 32;

    /// <summary>Сигнатура: «KS», мажорная версия, резерв.</summary>
    internal static ReadOnlySpan<byte> Prefix => [0x4B, 0x53, 0x01, 0x00];

    /// <summary>
    /// Проверяет сигнатуру Wire v1 без разбора и без исключений. Отличает контейнер от старых открытых данных.
    /// </summary>
    /// <param name="data">Начало данных или данные целиком.</param>
    /// <returns><see langword="true"/>, если данные начинаются с сигнатуры. Корректность контейнера не проверяется.</returns>
    public static bool IsEnvelope(ReadOnlySpan<byte> data) => data.StartsWith(Prefix);

    /// <summary>Проверяет имя провайдера или ключа: ASCII <c>[a-z][a-z0-9-]{0,62}</c>.</summary>
    internal static bool IsValidId(ReadOnlySpan<byte> id)
    {
        if (id.Length is 0 or > MaxIdSize || !char.IsAsciiLetterLower((char)id[0]))
        {
            return false;
        }

        foreach (var value in id[1..])
        {
            if (!char.IsAsciiLetterLower((char)value) && !char.IsAsciiDigit((char)value) && value != (byte)'-')
            {
                return false;
            }
        }

        return true;
    }

    /// <inheritdoc cref="IsValidId(ReadOnlySpan{byte})"/>
    internal static bool IsValidId(string? id)
    {
        if (id is not { Length: > 0 and <= MaxIdSize })
        {
            return false;
        }

        Span<byte> ascii = stackalloc byte[MaxIdSize];
        return System.Text.Ascii.FromUtf16(id, ascii, out var written) == System.Buffers.OperationStatus.Done
            && IsValidId(ascii[..written]);
    }
}
