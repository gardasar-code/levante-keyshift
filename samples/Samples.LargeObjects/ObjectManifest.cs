using System.Text.Json;
using System.Text.Json.Serialization;

namespace Levante.Keyshift.Samples.LargeObjects;

/// <summary>What a complete object consists of. It is encrypted as an ordinary record and stored after all parts.</summary>
/// <param name="Version">A new random value for every write. It is in the context of every part.</param>
/// <param name="Length">Length of the whole object in bytes.</param>
/// <param name="PartSize">Size of every part except the last one, which may be shorter.</param>
internal sealed record ObjectManifest(
    [property: JsonRequired] Guid Version,
    [property: JsonRequired] long Length,
    [property: JsonRequired] int PartSize)
{
    /// <summary>More than the manifest ever takes.</summary>
    public const int MaxSize = 256;

    /// <summary>Follows from the length, so the two cannot disagree.</summary>
    [JsonIgnore]
    public long PartCount => (Length / PartSize) + (Length % PartSize == 0 ? 0 : 1);

    public int GetPartLength(long index) => (int)Math.Min(PartSize, Length - (index * PartSize));

    public byte[] ToBytes() => JsonSerializer.SerializeToUtf8Bytes(this, JsonSerializerOptions.Web);

    /// <exception cref="InvalidDataException">It is a valid record, but not a manifest.</exception>
    public static ObjectManifest Parse(ReadOnlySpan<byte> content)
    {
        ObjectManifest? manifest;
        try
        {
            manifest = JsonSerializer.Deserialize<ObjectManifest>(content, JsonSerializerOptions.Web);
        }
        catch (JsonException)
        {
            // Without the inner exception: its text may contain a piece of the data.
            throw new InvalidDataException("The manifest cannot be read.");
        }

        return manifest is { Length: >= 0, PartSize: > 0 and <= EnvelopeFormat.MaxPlaintextSize } && manifest.Version != Guid.Empty
            ? manifest
            : throw new InvalidDataException("The manifest has invalid values.");
    }
}
