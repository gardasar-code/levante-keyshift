using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Levante.Keyshift.Crypto;

/// <summary>
/// Input of the index key: SHA-256 over the label, the tenant, the purpose and the value. This is a permanent format: after a change
/// stored indexes match nothing. Reference values are in <c>tests/vectors/vector.search-index.json</c>.
/// </summary>
internal static class SearchIndexInput
{
    public const int Size = SHA256.HashSizeInBytes;

    private const int GuidSize = 16;

    /// <summary>The label does not start any other hashed input of the SDK: the AAD has a zero byte after <c>LKS1</c>.</summary>
    private static ReadOnlySpan<byte> Label => "LKS1-index"u8;

    public static byte[] ComputeDigest(in SearchIndexContext context, ReadOnlySpan<byte> value)
    {
        var purposeSize = EncryptionContext.GetByteCount(context.Purpose);
        Span<byte> header = stackalloc byte[Label.Length + GuidSize + sizeof(uint) + EncryptionContext.MaxTextBytes + sizeof(uint)];
        Label.CopyTo(header);
        var rest = header[Label.Length..];
        context.TenantId.TryWriteBytes(rest, bigEndian: true, out _);
        rest = rest[GuidSize..];
        BinaryPrimitives.WriteUInt32BigEndian(rest, (uint)purposeSize);
        rest = rest[sizeof(uint)..];
        EncryptionContext.GetBytes(context.Purpose, rest);
        rest = rest[purposeSize..];
        BinaryPrimitives.WriteUInt32BigEndian(rest, (uint)value.Length);
        rest = rest[sizeof(uint)..];

        // The value is hashed in place: a copy would have to be cleared.
        using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        hash.AppendData(header[..^rest.Length]);
        hash.AppendData(value);
        return hash.GetHashAndReset();
    }
}
