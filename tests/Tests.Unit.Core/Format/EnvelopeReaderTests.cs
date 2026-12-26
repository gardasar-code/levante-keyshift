using Google.Protobuf;
using Levante.Keyshift.Format;
using Levante.Keyshift.Wire.V1;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

[Trait("Acceptance", "T05")]
public sealed class EnvelopeReaderTests
{
    private static readonly byte[] Prefix = [0x4B, 0x53, 0x01, 0x00];

    /// <summary>Each row: description, part of the reason in the message, and the full envelope.</summary>
    public static TheoryData<string, string, byte[]> InvalidEnvelopes
    {
        get
        {
            var valid = Build();
            return new TheoryData<string, string, byte[]>
            {
                { "empty", "signature is missing", [] },
                { "signature only", "required field is missing", Prefix },
                { "no signature", "signature is missing", valid[4..] },
                { "extra byte", "unknown field", [.. valid, 0] },
                { "unknown field 10", "unknown field", [.. valid, 0x52, 0x00] },
                { "field 0", "unknown field", [.. valid, 0x02, 0x00] },
                { "duplicate version", "duplicate field", [.. valid, 0x08, 0x01] },
                { "duplicate tag", "duplicate field", [.. valid, 0x42, 0x10, .. new byte[16]] },
                { "version as bytes", "wrong field type", [.. Prefix, 0x0A, 0x01, 0x01, .. valid[6..]] },
                { "provider as varint", "wrong field type", [.. valid[..8], 0x18, 0x01, .. SkipProvider(valid)] },
                { "invalid wire type 5", "wrong field type", [.. Prefix, 0x0D, 1, 0, 0, 0, .. valid[6..]] },
                { "non-minimal varint", "non-minimal form", [.. Prefix, 0x08, 0x81, 0x00, .. valid[6..]] },
                { "varint longer than 5 bytes", "longer than 5 bytes", [.. Prefix, 0x08, 0x81, 0x80, 0x80, 0x80, 0x80, 0x01, .. valid[6..]] },
                { "varint larger than uint32", "exceeds uint32", [.. Prefix, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F, .. valid[6..]] },
                { "version = 0", "required field is missing", [.. Prefix, 0x08, 0x00, .. valid[6..]] },
                { "algorithm = 0", "required field is missing", [.. valid[..6], 0x10, 0x00, .. valid[8..]] },
                { "length 4 GiB", "invalid field length", [.. valid[..8], 0x2A, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F] },
                { "length out of bounds", "envelope is truncated", [.. valid[..8], 0x3A, 0x80, 0x80, 0x80, 0x08] },
                { "no version", "required field is missing", [.. Prefix, .. valid[6..]] },
                { "no provider", "required field is missing", Build(static x => x.ProviderId = "") },
                { "no key", "required field is missing", Build(static x => x.KeyId = "") },
                { "no wrapped_dek", "required field is missing", Build(static x => x.WrappedDek = ByteString.Empty) },
                { "no nonce", "required field is missing", Build(static x => x.Nonce = ByteString.Empty) },
                { "no tag", "required field is missing", Build(static x => x.Tag = ByteString.Empty) },
                { "no commitment", "required field is missing", Build(static x => x.KeyCommitment = ByteString.Empty) },
                { "nonce 11 bytes", "invalid field length", Build(static x => x.Nonce = Bytes(11)) },
                { "nonce 13 bytes", "invalid field length", Build(static x => x.Nonce = Bytes(13)) },
                { "tag 15 bytes", "invalid field length", Build(static x => x.Tag = Bytes(15)) },
                { "commitment 31 bytes", "invalid field length", Build(static x => x.KeyCommitment = Bytes(31)) },
                { "wrapped_dek 16385 bytes", "invalid field length", Build(static x => x.WrappedDek = Bytes(16385)) },
                { "ciphertext 16 MiB + 1", "invalid field length", Build(static x => x.Ciphertext = Bytes(EnvelopeFormat.MaxPlaintextSize + 1)) },
                { "envelope larger than 17 MiB", "larger than 17 MiB", [.. valid, .. new byte[EnvelopeFormat.MaxEnvelopeSize]] },
                { "uppercase letters", "invalid route name", Build(static x => x.KeyId = "Key") },
                { "path separator", "invalid route name", Build(static x => x.KeyId = "a/b") },
                { "directory traversal", "invalid route name", Build(static x => x.KeyId = "a..") },
                { "starts with a digit", "invalid route name", Build(static x => x.ProviderId = "1a") },
                { "non-ASCII", "invalid route name", Build(static x => x.ProviderId = "añ") },
                { "name of 64 characters", "invalid field length", Build(static x => x.KeyId = new string('a', 64)) },
                { "exactly 17 MiB", "unknown field", [.. valid, .. new byte[EnvelopeFormat.MaxEnvelopeSize - valid.Length]] },
                { "no bytes after a field number", "envelope is truncated", [.. Prefix, 0x08] },
            };
        }
    }

    [Theory]
    [MemberData(nameof(InvalidEnvelopes), DisableDiscoveryEnumeration = true)]
    public void Should_Reject_Envelope_When_It_Is_Malformed(string description, string reason, byte[] envelope)
    {
        var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(envelope));

        Assert.True(error.Code == KeyshiftErrorCode.InvalidEnvelope, description);
        Assert.Contains("invalid envelope: ", error.Message, StringComparison.Ordinal);
        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
    }

    /// <summary>Each row: part of the reason in the message and the full envelope.</summary>
    public static TheoryData<string, byte[]> UnsupportedEnvelopes
    {
        get
        {
            var valid = Build();
            return new TheoryData<string, byte[]>
            {
                { "format version is not supported", Build(static x => x.FormatVersion = 2) },
                { "format version is not supported", Build(static x => x.FormatVersion = uint.MaxValue) },
                { "algorithm is not supported", Build(static x => x.AlgorithmId = 3) },

                // Such an envelope is new, not damaged, although its other fields break the rules of Wire v1.
                { "format version is not supported", [.. Build(static x => x.FormatVersion = 2), 0x52, 0x01, 0x00] },
                { "algorithm is not supported", Build(static x =>
                {
                    x.AlgorithmId = 3;
                    x.Nonce = ByteString.CopyFrom(new byte[24]);
                }) },
                { "envelope version is not supported", [0x4B, 0x53, 0x02, 0x00, .. valid[4..]] },
                { "envelope version is not supported", [0x4B, 0x53, 0x01, 0x01, .. valid[4..]] },
                { "envelope version is not supported", [0x4B, 0x53, 0x02, 0x00] },
            };
        }
    }

    [Theory]
    [MemberData(nameof(UnsupportedEnvelopes), DisableDiscoveryEnumeration = true)]
    public void Should_Report_Unsupported_Format_When_Version_Or_Algorithm_Is_Unknown(string reason, byte[] envelope)
    {
        var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(envelope));

        Assert.Equal(KeyshiftErrorCode.UnsupportedFormat, error.Code);
        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Accept_Name_When_It_Has_Maximum_Length()
    {
        var name = new string('a', 63);
        var envelope = Build(x => x.KeyId = name);

        Assert.Equal(63, envelope[EnvelopeReader.Read(envelope).KeyId].Length);
        Assert.True(EnvelopeFormat.IsValidId(name));
    }

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")]
    public void Should_Reject_Name_When_It_Is_Empty_Or_Longer_Than_63_Characters(string? name) =>
        Assert.False(EnvelopeFormat.IsValidId(name));

    [Fact]
    public void Should_Reject_Every_Truncation_When_Bytes_Are_Missing()
    {
        var valid = Build();

        for (var length = 0; length < valid.Length; length++)
        {
            var part = valid[..length];
            Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(part));
        }
    }

    [Fact]
    public void Should_Accept_Envelope_When_Fields_Are_Reordered_Or_Ciphertext_Is_Explicitly_Empty()
    {
        var valid = Build();
        byte[] reordered = [.. Prefix, .. valid[8..], .. valid[4..8]];
        byte[] explicitEmpty = [.. Build(static x => x.Ciphertext = ByteString.Empty), 0x3A, 0x00];
        var absent = Build(static x => x.Ciphertext = ByteString.Empty);

        Assert.Equal("key-1"u8.ToArray(), reordered[EnvelopeReader.Read(reordered).KeyId]);
        Assert.Empty(explicitEmpty[EnvelopeReader.Read(explicitEmpty).Ciphertext]);
        Assert.Empty(absent[EnvelopeReader.Read(absent).Ciphertext]);
    }

    [Fact]
    public void Should_Not_Allocate_By_Declared_Length_When_Envelope_Lies_About_Size()
    {
        byte[] envelope = [.. Build()[..8], 0x3A, 0x80, 0x80, 0x80, 0x08];
        _ = Record.Exception(() => EnvelopeReader.Read(envelope));

        var before = GC.GetAllocatedBytesForCurrentThread();
        _ = Record.Exception(() => EnvelopeReader.Read(envelope));
        var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

        Assert.True(allocated < 64 * 1024, $"Allocated {allocated} bytes.");
    }

    [Fact]
    public void Should_Only_Throw_Format_Exception_When_Input_Is_Random()
    {
        // The seed is fixed so that a failure is reproducible.
#pragma warning disable CA5394 // Randomness is used to generate inputs, not for cryptography.
        var random = new Random(20261221);
        var valid = Build();
        var accepted = 0;
        for (var i = 0; i < 100_000; i++)
        {
            byte[] mutated = [.. valid];
            for (var j = random.Next(1, 4); j > 0; j--)
            {
                mutated[random.Next(mutated.Length)] = (byte)random.Next(256);
            }

            var input = mutated.AsSpan(0, random.Next(4) == 0 ? random.Next(mutated.Length) : mutated.Length);
            try
            {
                EnvelopeReader.Read(input);
                accepted++;

                // Anything the strict reader accepted must also be understood by the reference parser.
                Envelope.Parser.ParseFrom(input[4..].ToArray());
            }
            catch (EnvelopeFormatException)
            {
                // The expected and only kind of failure.
            }
        }
#pragma warning restore CA5394

        Assert.InRange(accepted, 1, 99_999);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(127)]
    [InlineData(128)]
    [InlineData(16_384)]
    [InlineData(2_097_152)]
    public void Should_Produce_Exact_Size_And_Canonical_Bytes_When_Writing(int ciphertextLength)
    {
        var buffer = new byte[EnvelopeWriter.GetSize(6, 5, 300, ciphertextLength)];

        var layout = EnvelopeWriter.WriteFrame(
            buffer, EnvelopeFormat.ChaCha20Poly1305, "kms-aa"u8, "key-1"u8, new byte[300], ciphertextLength);

        Assert.Equal(buffer.Length, layout.Commitment.End.Value);
        // For an empty ciphertext the ranges differ, but both are empty.
        var parsed = EnvelopeReader.Read(buffer);
        Assert.Equal(ciphertextLength, buffer[parsed.Ciphertext].Length);
        Assert.Equal(layout, parsed with { Ciphertext = layout.Ciphertext });
        Assert.Equal(buffer[4..], Envelope.Parser.ParseFrom(buffer, 4, buffer.Length - 4).ToByteArray());
    }

    private static byte[] Build(Action<Envelope>? change = null)
    {
        var envelope = new Envelope
        {
            FormatVersion = 1,
            AlgorithmId = 1,
            ProviderId = "kms-a",
            KeyId = "key-1",
            WrappedDek = Bytes(60),
            Nonce = Bytes(12),
            Ciphertext = Bytes(20),
            Tag = Bytes(16),
            KeyCommitment = Bytes(32),
        };
        change?.Invoke(envelope);
        return [.. Prefix, .. envelope.ToByteArray()];
    }

    private static ByteString Bytes(int length) => ByteString.CopyFrom(new byte[length]);

    /// <summary>Remainder after the provider_id field: 4 + 2 + 2 header bytes and 2 + 5 field bytes.</summary>
    private static byte[] SkipProvider(byte[] valid) => valid[15..];
}
