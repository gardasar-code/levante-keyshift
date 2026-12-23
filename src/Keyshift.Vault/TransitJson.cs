using System.Buffers;
using System.Buffers.Text;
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

    /// <summary>Reads <c>data.ciphertext</c>.</summary>
    /// <exception cref="KeyProviderException">The response is invalid.</exception>
    public static byte[] ReadCiphertext(ReadOnlySpan<byte> response)
    {
        var reader = FindDataProperty(response, "ciphertext"u8);
        var value = new byte[reader.ValueSpan.Length];
        var length = CopyValue(reader, value);
        var result = value.AsSpan(0, length);
        return IsWrappedKey(result) ? result.ToArray() : throw Invalid();
    }

    /// <summary>Reads <c>data.plaintext</c> and decodes exactly 32 bytes.</summary>
    /// <param name="response">Response body.</param>
    /// <param name="destination">Key buffer, 32 bytes.</param>
    /// <exception cref="KeyProviderException">The response is invalid or the key length differs.</exception>
    public static void ReadPlaintext(ReadOnlySpan<byte> response, Span<byte> destination)
    {
        var reader = FindDataProperty(response, "plaintext"u8);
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

    /// <summary>Returns a reader positioned on the string value of <c>data.{name}</c>.</summary>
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
