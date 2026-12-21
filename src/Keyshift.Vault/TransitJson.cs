using System.Buffers;
using System.Buffers.Text;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Levante.Keyshift.Vault;

/// <summary>Запросы и ответы Transit без промежуточных строк для ключа данных.</summary>
internal static class TransitJson
{
    public const int DataKeySize = SecretKey.Size;

    private static readonly JsonWriterOptions WriterOptions = new()
    {
        // Обёртка заранее проверена на видимые символы ASCII, HTML-экранирование для неё не нужно.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>Тело <c>encrypt</c>: ключ данных и необязательная привязка.</summary>
    public static SensitiveBytes CreateEncryptRequest(ReadOnlySpan<byte> dataKey, ReadOnlySpan<byte> binding)
    {
        var writer = new FixedBufferWriter(256);
        using (var json = new Utf8JsonWriter(writer, WriterOptions))
        {
            json.WriteStartObject();
            json.WriteBase64String("plaintext"u8, dataKey);
            WriteBinding(json, binding);
            json.WriteEndObject();
        }

        return writer.ToSensitiveBytes();
    }

    /// <summary>Тело <c>decrypt</c> и <c>rewrap</c>: обёртка и необязательная привязка.</summary>
    public static SensitiveBytes CreateCiphertextRequest(ReadOnlySpan<byte> wrappedKey, ReadOnlySpan<byte> binding)
    {
        // Обратная косая черта и кавычка занимают два байта, остальные видимые символы ASCII — один.
        var writer = new FixedBufferWriter(256 + (6 * wrappedKey.Length));
        using (var json = new Utf8JsonWriter(writer, WriterOptions))
        {
            json.WriteStartObject();
            json.WriteString("ciphertext"u8, wrappedKey);
            WriteBinding(json, binding);
            json.WriteEndObject();
        }

        return writer.ToSensitiveBytes();
    }

    /// <summary>Читает <c>data.ciphertext</c>.</summary>
    /// <exception cref="KeyProviderException">Ответ некорректен.</exception>
    public static byte[] ReadCiphertext(ReadOnlySpan<byte> response)
    {
        var reader = FindDataProperty(response, "ciphertext"u8);
        var value = new byte[reader.ValueSpan.Length];
        var length = reader.CopyString(value);
        var result = value.AsSpan(0, length);
        return IsWrappedKey(result) ? result.ToArray() : throw Invalid();
    }

    /// <summary>Читает <c>data.plaintext</c> и декодирует ровно 32 байта.</summary>
    /// <param name="response">Тело ответа.</param>
    /// <param name="destination">Буфер ключа, 32 байта.</param>
    /// <exception cref="KeyProviderException">Ответ некорректен или длина ключа другая.</exception>
    public static void ReadPlaintext(ReadOnlySpan<byte> response, Span<byte> destination)
    {
        var reader = FindDataProperty(response, "plaintext"u8);
        const int encodedSize = 44;
        Span<byte> encoded = stackalloc byte[encodedSize];
        Span<byte> decoded = stackalloc byte[encodedSize];
        try
        {
            // Экранированное значение длиннее, но после раскрытия обязано занять ровно 44 символа Base64.
            if (reader.ValueSpan.Length is < encodedSize or > 6 * encodedSize)
            {
                throw Invalid();
            }

            int length;
            if (reader.ValueIsEscaped)
            {
                Span<byte> unescaped = stackalloc byte[6 * encodedSize];
                length = reader.CopyString(unescaped);
                unescaped[..Math.Min(length, encodedSize)].CopyTo(encoded);
                CryptographicOperations.ZeroMemory(unescaped);
            }
            else
            {
                length = reader.ValueSpan.Length;
                reader.ValueSpan[..encodedSize].CopyTo(encoded);
            }

            if (length != encodedSize
                || Base64.DecodeFromUtf8(encoded, decoded, out _, out var written) != OperationStatus.Done
                || written != DataKeySize)
            {
                throw Invalid();
            }

            decoded[..written].CopyTo(destination);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(encoded);
            CryptographicOperations.ZeroMemory(decoded);
        }
    }

    /// <summary>Проверяет форму <c>vault:vN:…</c>: только видимые символы ASCII.</summary>
    public static bool IsWrappedKey(ReadOnlySpan<byte> value) =>
        value.Length <= 16384 && !value.ContainsAnyExceptInRange((byte)'!', (byte)'~') && !GetVersion(value).IsEmpty;

    /// <summary>Возвращает номер версии ключа из обёртки или пустой срез.</summary>
    public static ReadOnlySpan<byte> GetVersion(ReadOnlySpan<byte> wrappedKey)
    {
        var prefix = "vault:v"u8;
        if (!wrappedKey.StartsWith(prefix))
        {
            return default;
        }

        var rest = wrappedKey[prefix.Length..];
        var end = rest.IndexOf((byte)':');
        return end > 0 && end < rest.Length - 1 && !rest[..end].ContainsAnyExceptInRange((byte)'0', (byte)'9')
            ? rest[..end]
            : default;
    }

    private static void WriteBinding(Utf8JsonWriter json, ReadOnlySpan<byte> binding)
    {
        if (!binding.IsEmpty)
        {
            json.WriteBase64String("associated_data"u8, binding);
        }
    }

    /// <summary>Возвращает ридер, стоящий на строковом значении <c>data.{name}</c>.</summary>
    private static Utf8JsonReader FindDataProperty(ReadOnlySpan<byte> response, ReadOnlySpan<byte> name)
    {
        try
        {
            var reader = new Utf8JsonReader(response);
            var isInsideData = false;
            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName)
                {
                    isInsideData &= reader.TokenType != JsonTokenType.EndObject || reader.CurrentDepth != 1;
                    continue;
                }

                var isTarget = isInsideData && reader.CurrentDepth == 2 && reader.ValueTextEquals(name);
                var isData = reader.CurrentDepth == 1 && reader.ValueTextEquals("data"u8);
                reader.Read();
                if (isTarget)
                {
                    return reader.TokenType == JsonTokenType.String ? reader : throw Invalid();
                }

                if (isData && reader.TokenType == JsonTokenType.StartObject)
                {
                    isInsideData = true;
                }
                else
                {
                    reader.Skip();
                }
            }
        }
        catch (JsonException)
        {
            // Исходное исключение не прикладывается: оно может указывать на содержимое ответа.
            throw Invalid();
        }

        throw Invalid();
    }

    private static KeyProviderException Invalid() =>
        new(KeyshiftErrorCode.ProviderRejected, "KMS вернул некорректный ответ.");

    /// <summary>Писатель в один массив заранее известного размера: при росте не остаются неочищенные копии.</summary>
    private sealed class FixedBufferWriter(int capacity) : IBufferWriter<byte>
    {
        private readonly byte[] _buffer = new byte[capacity];
        private int _length;

        public void Advance(int count) => _length += count;

        public Memory<byte> GetMemory(int sizeHint = 0) => _buffer.AsMemory(_length);

        public Span<byte> GetSpan(int sizeHint = 0) => _buffer.AsSpan(_length);

        public SensitiveBytes ToSensitiveBytes() => new(_buffer, _length);
    }
}

/// <summary>
/// Массив с секретом. Не берётся из пула: после отмены транспорт может ещё читать его, и возврат в пул отдал бы
/// память другому владельцу.
/// </summary>
internal sealed class SensitiveBytes(byte[] buffer, int length) : IDisposable
{
    public byte[] Buffer => buffer;

    public int Length => length;

    public ReadOnlySpan<byte> Span => buffer.AsSpan(0, length);

    public void Dispose() => CryptographicOperations.ZeroMemory(buffer);
}
