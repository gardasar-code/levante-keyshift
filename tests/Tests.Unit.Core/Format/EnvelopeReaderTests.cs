using Google.Protobuf;
using Levante.Keyshift.Format;
using Levante.Keyshift.Wire.V1;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

[Trait("Acceptance", "T05")]
public sealed class EnvelopeReaderTests
{
    private static readonly byte[] Prefix = [0x4B, 0x53, 0x01, 0x00];

    /// <summary>Каждая строка: описание и полный контейнер.</summary>
    public static TheoryData<string, byte[]> InvalidEnvelopes
    {
        get
        {
            var valid = Build();
            return new TheoryData<string, byte[]>
            {
                { "пусто", [] },
                { "только сигнатура", Prefix },
                { "нет сигнатуры", valid[4..] },
                { "лишний байт", [.. valid, 0] },
                { "неизвестное поле 10", [.. valid, 0x52, 0x00] },
                { "поле 0", [.. valid, 0x02, 0x00] },
                { "дубликат version", [.. valid, 0x08, 0x01] },
                { "дубликат tag", [.. valid, 0x42, 0x10, .. new byte[16]] },
                { "version как bytes", [.. Prefix, 0x0A, 0x01, 0x01, .. valid[6..]] },
                { "provider как varint", [.. valid[..8], 0x18, 0x01, .. SkipProvider(valid)] },
                { "неверный wire type 5", [.. Prefix, 0x0D, 1, 0, 0, 0, .. valid[6..]] },
                { "неминимальный varint", [.. Prefix, 0x08, 0x81, 0x00, .. valid[6..]] },
                { "varint длиннее 5 байт", [.. Prefix, 0x08, 0x81, 0x80, 0x80, 0x80, 0x80, 0x01, .. valid[6..]] },
                { "varint больше uint32", [.. Prefix, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0x1F, .. valid[6..]] },
                { "version = 0", [.. Prefix, 0x08, 0x00, .. valid[6..]] },
                { "algorithm = 0", [.. valid[..6], 0x10, 0x00, .. valid[8..]] },
                { "длина 4 GiB", [.. valid[..8], 0x2A, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F] },
                { "длина за границей", [.. valid[..8], 0x3A, 0x80, 0x80, 0x80, 0x08] },
                { "нет version", [.. Prefix, .. valid[6..]] },
                { "нет provider", Build(static x => x.ProviderId = "") },
                { "нет key", Build(static x => x.KeyId = "") },
                { "нет wrapped_dek", Build(static x => x.WrappedDek = ByteString.Empty) },
                { "нет nonce", Build(static x => x.Nonce = ByteString.Empty) },
                { "нет tag", Build(static x => x.Tag = ByteString.Empty) },
                { "нет commitment", Build(static x => x.KeyCommitment = ByteString.Empty) },
                { "nonce 11 байт", Build(static x => x.Nonce = Bytes(11)) },
                { "nonce 13 байт", Build(static x => x.Nonce = Bytes(13)) },
                { "tag 15 байт", Build(static x => x.Tag = Bytes(15)) },
                { "commitment 31 байт", Build(static x => x.KeyCommitment = Bytes(31)) },
                { "wrapped_dek 16385 байт", Build(static x => x.WrappedDek = Bytes(16385)) },
                { "ciphertext 16 MiB + 1", Build(static x => x.Ciphertext = Bytes(EnvelopeFormat.MaxPlaintextSize + 1)) },
                { "контейнер больше 17 MiB", [.. valid, .. new byte[EnvelopeFormat.MaxEnvelopeSize]] },
                { "заглавные буквы", Build(static x => x.KeyId = "Key") },
                { "разделитель пути", Build(static x => x.KeyId = "a/b") },
                { "обход каталога", Build(static x => x.KeyId = "a..") },
                { "начало с цифры", Build(static x => x.ProviderId = "1a") },
                { "не ASCII", Build(static x => x.ProviderId = "añ") },
                { "имя 64 символа", Build(static x => x.KeyId = new string('a', 64)) },
            };
        }
    }

    [Theory]
    [MemberData(nameof(InvalidEnvelopes), DisableDiscoveryEnumeration = true)]
    public void Should_Reject_Envelope_When_It_Is_Malformed(string description, byte[] envelope)
    {
        var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(envelope));

        Assert.True(error.Code == KeyshiftErrorCode.InvalidEnvelope, description);
    }

    [Fact]
    public void Should_Report_Unsupported_Format_When_Version_Or_Algorithm_Is_Unknown()
    {
        var valid = Build();
        byte[][] envelopes =
        [
            Build(static x => x.FormatVersion = 2),
            Build(static x => x.AlgorithmId = 2),
            [0x4B, 0x53, 0x02, 0x00, .. valid[4..]],
            [0x4B, 0x53, 0x01, 0x01, .. valid[4..]],
        ];

        Assert.All(envelopes, static envelope =>
        {
            var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(envelope));
            Assert.Equal(KeyshiftErrorCode.UnsupportedFormat, error.Code);
        });
    }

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

        Assert.True(allocated < 64 * 1024, $"Выделено {allocated} байт.");
    }

    [Fact]
    public void Should_Only_Throw_Format_Exception_When_Input_Is_Random()
    {
        // Зерно фиксировано, чтобы падение воспроизводилось.
#pragma warning disable CA5394 // Случайность нужна для генерации входов, а не для криптографии.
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

                // Всё, что принял строгий ридер, обязан понять и эталонный парсер.
                Envelope.Parser.ParseFrom(input[4..].ToArray());
            }
            catch (EnvelopeFormatException)
            {
                // Ожидаемый и единственный вид отказа.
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

        var layout = EnvelopeWriter.WriteFrame(buffer, "kms-aa"u8, "key-1"u8, new byte[300], ciphertextLength);

        Assert.Equal(buffer.Length, layout.Commitment.End.Value);
        // Для пустого ciphertext диапазоны различаются, но оба пусты.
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

    /// <summary>Остаток после поля provider_id: 4 + 2 + 2 байта заголовка и 2 + 5 байт поля.</summary>
    private static byte[] SkipProvider(byte[] valid) => valid[15..];
}
