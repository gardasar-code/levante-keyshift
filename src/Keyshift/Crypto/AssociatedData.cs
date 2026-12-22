using System.Buffers.Binary;
using System.Security.Cryptography;

namespace Levante.Keyshift.Crypto;

/// <summary>
/// Canonical representation of the context. The buffer starts with the commitment label, so both forms, the AAD
/// and the HMAC input, are obtained without extra copying.
/// </summary>
internal sealed class AssociatedData
{
    private const int GuidSize = 16;

    private readonly byte[] _buffer;

    private AssociatedData(byte[] buffer) => _buffer = buffer;

    private static ReadOnlySpan<byte> CommitmentLabel => "LKS1-commit"u8;

    private static ReadOnlySpan<byte> Magic => "LKS1"u8;

    /// <summary>AAD for AES-GCM.</summary>
    public ReadOnlySpan<byte> Aad => _buffer.AsSpan(CommitmentLabel.Length);

    /// <summary>HMAC input: label and AAD.</summary>
    public ReadOnlySpan<byte> CommitmentInput => _buffer;

    public static AssociatedData Create(in EncryptionContext context, int algorithmId)
    {
        var purposeSize = EncryptionContext.GetByteCount(context.Purpose);
        var resourceSize = EncryptionContext.GetByteCount(context.ResourceId);
        var buffer = new byte[
            CommitmentLabel.Length + Magic.Length + (4 * sizeof(uint)) + GuidSize + purposeSize + resourceSize];

        CommitmentLabel.CopyTo(buffer);
        var rest = buffer.AsSpan(CommitmentLabel.Length);
        Magic.CopyTo(rest);
        rest = rest[Magic.Length..];
        rest = WriteUInt32(rest, EnvelopeFormat.FormatVersion);
        rest = WriteUInt32(rest, (uint)algorithmId);
        context.TenantId.TryWriteBytes(rest, bigEndian: true, out _);
        rest = rest[GuidSize..];
        rest = WriteText(rest, context.Purpose, purposeSize);
        WriteText(rest, context.ResourceId, resourceSize);
        return new AssociatedData(buffer);
    }

    /// <summary>Binds the wrapped key to the context: SHA-256 of the AAD.</summary>
    public byte[] ComputeBinding() => SHA256.HashData(Aad);

    private static Span<byte> WriteUInt32(Span<byte> destination, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination, value);
        return destination[sizeof(uint)..];
    }

    private static Span<byte> WriteText(Span<byte> destination, string text, int size)
    {
        destination = WriteUInt32(destination, (uint)size);
        EncryptionContext.GetBytes(text, destination);
        return destination[size..];
    }
}
