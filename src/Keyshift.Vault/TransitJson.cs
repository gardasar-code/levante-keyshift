using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Levante.Keyshift.Vault;

/// <summary>Transit requests and responses without intermediate strings for the data key.</summary>
internal static class TransitJson
{
    public const int DataKeySize = SecretKey.Size;

    private static readonly JsonWriterOptions WriterOptions = new()
    {
        // The wrapped key is validated in advance for visible ASCII characters, so it needs no HTML escaping.
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    /// <summary>The <c>encrypt</c> body: the data key and an optional binding.</summary>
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

    /// <summary>The <c>decrypt</c> and <c>rewrap</c> body: the wrapped key and an optional binding.</summary>
    public static SensitiveBytes CreateCiphertextRequest(ReadOnlySpan<byte> wrappedKey, ReadOnlySpan<byte> binding)
    {
        // Backslash and quote take two bytes, other visible ASCII characters take one.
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

    /// <summary>The <c>batch_input</c> body. Each item gets its position as <c>reference</c>.</summary>
    /// <param name="count">Number of items.</param>
    /// <param name="wrappedKeysSize">Total length of the wrapped keys in the items.</param>
    /// <param name="writeItem">Writes the properties of an item: a key or a wrapped key, and a binding.</param>
    /// <param name="writeCommon">Writes the properties of the whole request, if there are any.</param>
    public static SensitiveBytes CreateBatchRequest(
        int count, int wrappedKeysSize, Action<Utf8JsonWriter, int> writeItem, Action<Utf8JsonWriter>? writeCommon = null)
    {
        // Everything in an item except the wrapped key takes less than 256 bytes.
        var writer = new FixedBufferWriter(256 + (256 * count) + (6 * wrappedKeysSize));
        try
        {
            using var json = new Utf8JsonWriter(writer, WriterOptions);
            json.WriteStartObject();
            writeCommon?.Invoke(json);
            json.WriteStartArray("batch_input"u8);
            for (var i = 0; i < count; i++)
            {
                json.WriteStartObject();
                writeItem(json, i);
                json.WriteString("reference"u8, i.ToString(CultureInfo.InvariantCulture));
                json.WriteEndObject();
            }

            json.WriteEndArray();
            json.WriteEndObject();
        }
        catch
        {
            writer.Clear();
            throw;
        }

        return writer.ToSensitiveBytes();
    }

    /// <summary>Writes the data key of a batch item.</summary>
    public static void WritePlaintext(Utf8JsonWriter json, ReadOnlySpan<byte> dataKey, ReadOnlySpan<byte> binding)
    {
        json.WriteBase64String("plaintext"u8, dataKey);
        WriteBinding(json, binding);
    }

    /// <summary>Writes the wrapped key of a batch item.</summary>
    public static void WriteCiphertext(Utf8JsonWriter json, ReadOnlySpan<byte> wrappedKey, ReadOnlySpan<byte> binding)
    {
        json.WriteString("ciphertext"u8, wrappedKey);
        WriteBinding(json, binding);
    }

    /// <summary>
    /// Fixes the algorithm and the first key version for <c>hmac</c>. By default the server takes the latest version, so a rotation would
    /// change every index. It ignores a version inside an item, so this is written once for the request.
    /// </summary>
    public static void WriteIndexKeyVersion(Utf8JsonWriter json)
    {
        json.WriteString("algorithm"u8, "sha2-256"u8);
        json.WriteNumber("key_version"u8, 1);
    }

    /// <summary>Reads the index of a batch item: <c>vault:v1:</c> and exactly 32 bytes in Base64.</summary>
    /// <exception cref="KeyProviderException">The value is invalid or made with another key version.</exception>
    public static byte[] ReadIndexValue(ReadOnlySpan<byte> value)
    {
        var prefix = "vault:v1:"u8;
        var reader = ReadValue(value);
        var text = new byte[reader.ValueSpan.Length];
        var encoded = text.AsSpan(0, CopyValue(reader, text));
        var index = new byte[SHA256.HashSizeInBytes];
        return encoded.StartsWith(prefix)
            && encoded.Length == prefix.Length + Base64.GetMaxEncodedToUtf8Length(index.Length)
            && Base64.DecodeFromUtf8(encoded[prefix.Length..], text, out _, out var written) == OperationStatus.Done
            && written == index.Length
            && text.AsSpan(0, written).TryCopyTo(index)
                ? index
                : throw Invalid();
    }

    /// <summary>
    /// Finds the values in <c>data.batch_results</c>. Every item must be in its place and carry its <c>reference</c>.
    /// </summary>
    /// <param name="response">Response body.</param>
    /// <param name="name"><c>ciphertext</c>, <c>plaintext</c> or <c>hmac</c>.</param>
    /// <param name="count">Number of items in the request.</param>
    /// <returns>
    /// Position of each value in the response, or <see langword="null"/> for an item with <c>error</c>. Such an item may also have
    /// an empty value, so only the absence of <c>error</c> means success.
    /// </returns>
    /// <exception cref="KeyProviderException">Items are missing, repeated or unexpected, or there are no results.</exception>
    public static Range?[] ReadBatch(ReadOnlySpan<byte> response, ReadOnlySpan<byte> name, int count)
    {
        try
        {
            var reader = FindDataProperty(response, "batch_results"u8, JsonTokenType.StartArray);
            var values = new Range?[count];
            var index = 0;
            while (reader.Read() && reader.TokenType == JsonTokenType.StartObject)
            {
                if (index == count)
                {
                    throw Invalid();
                }

                values[index] = ReadBatchItem(ref reader, name, index);
                index++;
            }

            return reader.TokenType == JsonTokenType.EndArray && index == count ? values : throw Invalid();
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            throw Invalid();
        }
    }

    /// <summary>Reads <c>data.ciphertext</c>.</summary>
    /// <exception cref="KeyProviderException">The response is invalid.</exception>
    public static byte[] ReadCiphertext(ReadOnlySpan<byte> response) =>
        ReadCiphertext(FindDataProperty(response, "ciphertext"u8, JsonTokenType.String));

    /// <summary>Reads the value of a batch item found by <see cref="ReadBatch"/>.</summary>
    /// <exception cref="KeyProviderException">The value is invalid.</exception>
    public static byte[] ReadCiphertextValue(ReadOnlySpan<byte> value) => ReadCiphertext(ReadValue(value));

    private static byte[] ReadCiphertext(Utf8JsonReader reader)
    {
        var value = new byte[reader.ValueSpan.Length];
        var length = CopyValue(reader, value);
        var result = value.AsSpan(0, length);
        return IsWrappedKey(result) ? result.ToArray() : throw Invalid();
    }

    /// <summary>Reads <c>data.plaintext</c> and decodes exactly 32 bytes.</summary>
    /// <param name="response">Response body.</param>
    /// <param name="destination">Key buffer, 32 bytes.</param>
    /// <exception cref="KeyProviderException">The response is invalid or the key length differs.</exception>
    public static void ReadPlaintext(ReadOnlySpan<byte> response, Span<byte> destination) =>
        ReadPlaintext(FindDataProperty(response, "plaintext"u8, JsonTokenType.String), destination);

    /// <summary>Reads the value of a batch item found by <see cref="ReadBatch"/>.</summary>
    /// <exception cref="KeyProviderException">The value is invalid or the key length differs.</exception>
    public static void ReadPlaintextValue(ReadOnlySpan<byte> value, Span<byte> destination) =>
        ReadPlaintext(ReadValue(value), destination);

    private static void ReadPlaintext(Utf8JsonReader reader, Span<byte> destination)
    {
        const int encodedSize = 44;
        Span<byte> encoded = stackalloc byte[encodedSize];
        Span<byte> decoded = stackalloc byte[encodedSize];
        try
        {
            // The escaped value is longer, but after unescaping it must be exactly 44 Base64 characters.
            if (reader.ValueSpan.Length is < encodedSize or > 6 * encodedSize)
            {
                throw Invalid();
            }

            int length;
            if (reader.ValueIsEscaped)
            {
                Span<byte> unescaped = stackalloc byte[6 * encodedSize];
                try
                {
                    length = CopyValue(reader, unescaped);
                    unescaped[..Math.Min(length, encodedSize)].CopyTo(encoded);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(unescaped);
                }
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

    /// <summary>Reads <c>request_id</c>, the identifier of the entry in the KMS audit log.</summary>
    /// <returns>The identifier, or <see langword="null"/> if it is absent or is not a UUID. An invalid body is not an error here.</returns>
    public static string? ReadRequestId(ReadOnlySpan<byte> response)
    {
        const int uuidSize = 36;
        try
        {
            var reader = new Utf8JsonReader(response);
            while (reader.Read())
            {
                if (reader.TokenType != JsonTokenType.PropertyName || reader.CurrentDepth != 1)
                {
                    continue;
                }

                var isTarget = reader.ValueTextEquals("request_id"u8);
                reader.Read();
                if (isTarget)
                {
                    // Only a checked value becomes a string: the body may hold a data key.
                    return reader.TokenType == JsonTokenType.String
                        && reader.ValueSpan.Length == uuidSize
                        && Utf8Parser.TryParse(reader.ValueSpan, out Guid _, out var read, 'D')
                        && read == uuidSize
                            ? Encoding.ASCII.GetString(reader.ValueSpan)
                            : null;
                }

                reader.Skip();
            }
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            // The operation reads the same body next and decides whether it is usable.
        }

        return null;
    }

    /// <summary>Checks the <c>vault:vN:…</c> form: visible ASCII characters only.</summary>
    public static bool IsWrappedKey(ReadOnlySpan<byte> value) =>
        value.Length <= 16384 && !value.ContainsAnyExceptInRange((byte)'!', (byte)'~') && !GetVersion(value).IsEmpty;

    /// <summary>Returns the key version number from the wrapped key, or an empty span.</summary>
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

    private static Range? ReadBatchItem(ref Utf8JsonReader reader, ReadOnlySpan<byte> name, int index)
    {
        Range? value = null;
        var isFailed = false;
        var isReferenced = false;
        while (reader.Read() && reader.TokenType == JsonTokenType.PropertyName)
        {
            var isValue = reader.ValueTextEquals(name);
            var isReference = reader.ValueTextEquals("reference"u8);
            isFailed |= reader.ValueTextEquals("error"u8);
            reader.Read();
            if (isValue)
            {
                value = value is null && reader.TokenType == JsonTokenType.String
                    ? (int)reader.TokenStartIndex..(int)reader.BytesConsumed
                    : throw Invalid();
            }
            else if (isReference)
            {
                isReferenced = !isReferenced
                    && reader.TokenType == JsonTokenType.String
                    && reader.ValueTextEquals(index.ToString(CultureInfo.InvariantCulture))
                        ? true
                        : throw Invalid();
            }
            else
            {
                reader.Skip();
            }
        }

        return !isReferenced || (value is null && !isFailed) ? throw Invalid() : isFailed ? null : value;
    }

    /// <summary>Returns a reader positioned on a string that was already found in a valid response.</summary>
    private static Utf8JsonReader ReadValue(ReadOnlySpan<byte> value)
    {
        var reader = new Utf8JsonReader(value);
        reader.Read();
        return reader;
    }

    /// <summary>Returns a reader positioned on the value of <c>data.{name}</c>.</summary>
    private static Utf8JsonReader FindDataProperty(ReadOnlySpan<byte> response, ReadOnlySpan<byte> name, JsonTokenType type)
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
                    return reader.TokenType == type ? reader : throw Invalid();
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
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            // InvalidOperationException: a property name with a lone surrogate.
            // The original exception is not attached: it may point to the response contents.
            throw Invalid();
        }

        throw Invalid();
    }

    /// <summary>Unescapes the string value. The reader does not check UTF-8 and surrogates until this point.</summary>
    private static int CopyValue(Utf8JsonReader reader, Span<byte> destination)
    {
        try
        {
            return reader.CopyString(destination);
        }
        catch (InvalidOperationException)
        {
            throw Invalid();
        }
    }

    private static KeyProviderException Invalid() =>
        new(KeyshiftErrorCode.ProviderRejected, "the KMS returned an invalid response.");

    /// <summary>Writer into a single array of a known size: growing leaves no uncleared copies behind.</summary>
    private sealed class FixedBufferWriter(int capacity) : IBufferWriter<byte>
    {
        private readonly byte[] _buffer = new byte[capacity];
        private int _length;

        public void Advance(int count) => _length += count;

        public Memory<byte> GetMemory(int sizeHint = 0) => _buffer.AsMemory(_length);

        public Span<byte> GetSpan(int sizeHint = 0) => _buffer.AsSpan(_length);

        public void Clear() => CryptographicOperations.ZeroMemory(_buffer);

        public SensitiveBytes ToSensitiveBytes() => new(_buffer, _length);
    }
}

/// <summary>
/// Array holding a secret. Not taken from the pool: after cancellation the transport may still read it, and returning
/// it to the pool would hand the memory to another owner.
/// </summary>
internal sealed class SensitiveBytes(byte[] buffer, int length) : IDisposable
{
    public byte[] Buffer => buffer;

    public int Length => length;

    public ReadOnlySpan<byte> Span => buffer.AsSpan(0, length);

    public void Dispose() => CryptographicOperations.ZeroMemory(buffer);
}
