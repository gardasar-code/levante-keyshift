using System.Text;
using System.Text.Json;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Fuzzing;

/// <summary>
/// Parsing of Transit responses. Any body is either rejected with <see cref="KeyProviderException"/> or yields the value
/// that <see cref="JsonDocument"/> sees.
/// </summary>
internal static class TransitTarget
{
    private static readonly JsonDocumentOptions Strict = new() { AllowDuplicateProperties = false };

    /// <summary>Bodies of successful responses as Vault and OpenBao send them, plus JSON escapes.</summary>
    public static IReadOnlyList<byte[]> Seeds { get; } =
    [
        """{"request_id":"7d1f6b0a-52c3-4e98-b7a4-c1e0935d8f26","lease_id":"","renewable":false,"data":{"ciphertext":"vault:v1:AAAA","key_version":1},"warnings":null}"""u8.ToArray(),
        """{"data":{"plaintext":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}}"""u8.ToArray(),
        """{"d\u0061ta":{"key_version":[1,{"a":2}],"ciphertext":"vault:v12:\u0041\/+=\"\\"},"auth":{"x":1.5e3}}"""u8.ToArray(),
        """{"data":{"plaintext":"\u0041AECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}}"""u8.ToArray(),
        """{"data":null,"errors":["\ud83d\ude00"]}"""u8.ToArray(),
    ];

    public static void Run(ReadOnlySpan<byte> input)
    {
        RunCiphertext(input);
        RunPlaintext(input);
        RunRequestId(input);
    }

    /// <summary>The value goes into traces, so it is either a UUID from the top level of the body or nothing.</summary>
    private static void RunRequestId(ReadOnlySpan<byte> input)
    {
        var actual = TransitJson.ReadRequestId(input);
        FuzzInvariantException.ThrowIf(actual is not null && !Guid.TryParseExact(actual, "D", out _), "the identifier is not a UUID");
        if (actual is not null && TryReadReference(input, "request_id", out var expected, isInsideData: false))
        {
            FuzzInvariantException.ThrowIf(actual != expected, "the identifier differs");
        }
    }

    private static void RunCiphertext(ReadOnlySpan<byte> input)
    {
        byte[]? actual = null;
        try
        {
            actual = TransitJson.ReadCiphertext(input);
        }
        catch (KeyProviderException)
        {
        }

        FuzzInvariantException.ThrowIf(
            actual is not null && (!TransitJson.IsWrappedKey(actual) || TransitJson.GetVersion(actual).IsEmpty),
            "an invalid wrapped key is accepted");

        if (TryReadReference(input, "ciphertext", out var text))
        {
            var expected = text is null ? null : Encoding.UTF8.GetBytes(text);
            var isValid = expected is not null && TransitJson.IsWrappedKey(expected);
            FuzzInvariantException.ThrowIf(isValid != actual is not null, "ciphertext acceptance differs");
            FuzzInvariantException.ThrowIf(isValid && !actual.AsSpan().SequenceEqual(expected), "ciphertext differs");
        }
    }

    private static void RunPlaintext(ReadOnlySpan<byte> input)
    {
        Span<byte> actual = stackalloc byte[TransitJson.DataKeySize];
        actual.Clear();
        var isAccepted = false;
        try
        {
            TransitJson.ReadPlaintext(input, actual);
            isAccepted = true;
        }
        catch (KeyProviderException)
        {
            FuzzInvariantException.ThrowIf(actual.ContainsAnyExcept((byte)0), "a rejected key is left in the buffer");
        }

        if (TryReadReference(input, "plaintext", out var text))
        {
            Span<byte> expected = stackalloc byte[TransitJson.DataKeySize];
            var isValid = text is { Length: 44 }
                && Convert.TryFromBase64String(text, expected, out var written)
                && written == TransitJson.DataKeySize
                // Convert accepts non-zero trailing bits on net10.0 and rejects them on net11.0. Our reader is always strict.
                && Convert.ToBase64String(expected) == text;
            FuzzInvariantException.ThrowIf(isValid != isAccepted, "plaintext acceptance differs");
            FuzzInvariantException.ThrowIf(isValid && !actual.SequenceEqual(expected), "plaintext differs");
        }
    }

    /// <summary>
    /// Reads <c>data.{name}</c> or <c>{name}</c> independently. Returns <see langword="false"/> when the body is not strict JSON: our
    /// reader stops at the value and does not look at the rest of the body, so there is nothing to compare.
    /// </summary>
    private static bool TryReadReference(ReadOnlySpan<byte> input, string name, out string? value, bool isInsideData = true)
    {
        value = null;
        try
        {
            using var document = JsonDocument.Parse(input.ToArray(), Strict);
            var data = document.RootElement;
            if ((!isInsideData || (data.ValueKind == JsonValueKind.Object && data.TryGetProperty("data", out data)))
                && data.ValueKind == JsonValueKind.Object
                && data.TryGetProperty(name, out var property)
                && property.ValueKind == JsonValueKind.String)
            {
                value = property.GetString();
            }

            return true;
        }
        catch (Exception exception) when (exception is JsonException or InvalidOperationException)
        {
            // InvalidOperationException: a string with invalid UTF-8 or a lone surrogate.
            return false;
        }
    }
}
