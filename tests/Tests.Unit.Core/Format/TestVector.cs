using System.Text.Json;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

/// <summary>Test vector read independently of the generator.</summary>
internal sealed class TestVector
{
    private readonly JsonElement _root;

    private TestVector(JsonElement root) => _root = root;

    public static TestVector Current { get; } = Load("vector.json");

    /// <summary>The same record with ChaCha20-Poly1305.</summary>
    public static TestVector ChaCha20 { get; } = Load("vector.chacha20.json");

    public static TestVector Legacy { get; } = Load("vector.legacy.json");

    public EncryptionContext Context => EncryptionContext.Create(
        Guid.Parse(Text("tenantId")), Text("purpose"), Text("resourceId"));

    public IReadOnlyList<(string ProviderId, byte[] Kek, byte[] Envelope)> Samples =>
    [
        .. _root.GetProperty("samples").EnumerateArray().Select(static x => (
            x.GetProperty("providerId").GetString()!,
            Convert.FromHexString(x.GetProperty("kekHex").GetString()!),
            x.GetProperty("envelopeBase64").GetBytesFromBase64())),
    ];

    public byte[] Hex(string name) => Convert.FromHexString(Text(name));

    private static TestVector Load(string file)
    {
        using var document = JsonDocument.Parse(
            File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "vectors", file)));
        return new TestVector(document.RootElement.Clone());
    }

    private string Text(string name) => _root.GetProperty(name).GetString()!;
}
