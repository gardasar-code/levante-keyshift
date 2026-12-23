using System.Security.Cryptography;
using Google.Protobuf;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Format;
using Levante.Keyshift.Wire.V1;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

[Trait("Acceptance", "T01")]
public sealed class VectorTests
{
    private static readonly TestVector Vector = TestVector.Current;

    [Fact]
    public void Should_Match_Aad_When_Context_Has_Network_Order_Guid_And_Non_Ascii_Text()
    {
        var data = AssociatedData.Create(Vector.Context, EnvelopeFormat.Aes256Gcm);

        Assert.Equal(Vector.Hex("aadHex"), data.Aad.ToArray());
        Assert.Equal(TestVector.Legacy.Hex("aadHex"), data.Aad.ToArray());
        Assert.Equal(SHA256.HashData(Vector.Hex("aadHex")), data.ComputeBinding());
    }

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm)]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305)]
    public void Should_Decrypt_Same_Plaintext_When_Samples_Use_Different_Kms(int algorithmId)
    {
        var vector = GetVector(algorithmId);
        Assert.Equal(2, vector.Samples.Count);
        foreach (var (providerId, kek, envelope) in vector.Samples)
        {
            var layout = EnvelopeReader.Read(envelope);
            using var key = Unwrap(kek, envelope[layout.WrappedKey]);
            var plaintext = new byte[envelope[layout.Ciphertext].Length];

            EnvelopeCipher.Open(
                key, AssociatedData.Create(vector.Context, layout.AlgorithmId), envelope, layout, plaintext);

            Assert.Equal(algorithmId, layout.AlgorithmId);
            Assert.Equal(vector.Hex("plaintextHex"), plaintext);
            Assert.Equal(vector.Hex("ciphertextHex"), envelope[layout.Ciphertext]);
            Assert.Equal(vector.Hex("nonceHex"), envelope[layout.Nonce]);
            Assert.Equal(vector.Hex("tagHex"), envelope[layout.Tag]);
            Assert.Equal(vector.Hex("commitmentHex"), envelope[layout.Commitment]);
            Assert.Equal(System.Text.Encoding.ASCII.GetBytes(providerId), envelope[layout.ProviderId]);
        }
    }

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm)]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305)]
    public void Should_Clear_Output_And_Explain_Refusal_When_Tag_Does_Not_Match(int algorithmId)
    {
        var (_, kek, valid) = GetVector(algorithmId).Samples[0];
        byte[] envelope = [.. valid];
        var layout = EnvelopeReader.Read(envelope);
        using var key = Unwrap(kek, envelope[layout.WrappedKey]);
        envelope[layout.Tag.Start.Value] ^= 1;
        var plaintext = new byte[envelope[layout.Ciphertext].Length];
        Array.Fill(plaintext, (byte)0xAA);

        var error = Assert.Throws<EnvelopeAuthenticationException>(() => EnvelopeCipher.Open(
            key, AssociatedData.Create(Vector.Context, layout.AlgorithmId), envelope, layout, plaintext));

        Assert.Contains("authentication failed", error.Message, StringComparison.Ordinal);
        Assert.All(plaintext, static x => Assert.Equal(0, x));
    }

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm)]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305)]
    public void Should_Reproduce_Vector_Bytes_When_Writing_With_Fixed_Key_And_Nonce(int algorithmId)
    {
        var (providerId, kek, expected) = GetVector(algorithmId).Samples[0];
        var wrapped = expected[EnvelopeReader.Read(expected).WrappedKey];
        using var key = Unwrap(kek, wrapped);
        var provider = System.Text.Encoding.ASCII.GetBytes(providerId);
        var plaintext = Vector.Hex("plaintextHex");
        var actual = new byte[EnvelopeWriter.GetSize(provider.Length, 8, wrapped.Length, plaintext.Length)];

        var layout = EnvelopeWriter.WriteFrame(actual, algorithmId, provider, "test-key"u8, wrapped, plaintext.Length);
        Vector.Hex("nonceHex").CopyTo(actual.AsSpan(layout.Nonce));
        EnvelopeCipher.SealWithExistingNonce(
            key, AssociatedData.Create(Vector.Context, algorithmId), plaintext, actual, layout);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void Should_Match_Reference_Parser_When_Envelope_Is_Read_By_Google_Protobuf()
    {
        var envelope = Vector.Samples[1].Envelope;

        var parsed = Envelope.Parser.ParseFrom(envelope, 4, envelope.Length - 4);
        var layout = EnvelopeReader.Read(envelope);

        Assert.Equal((1u, 1u), (parsed.FormatVersion, parsed.AlgorithmId));
        Assert.Equal("test-key", parsed.KeyId);
        Assert.Equal(parsed.WrappedDek.ToByteArray(), envelope[layout.WrappedKey]);
        Assert.Equal(parsed.KeyCommitment.ToByteArray(), envelope[layout.Commitment]);
        Assert.Equal(envelope[4..], parsed.ToByteArray());
    }

    [Fact]
    public void Should_Reject_Legacy_Envelope_When_Prefix_Is_Missing()
    {
        var envelope = TestVector.Legacy.Samples[0].Envelope;

        Assert.False(EnvelopeFormat.IsEnvelope(envelope));
        var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(envelope));
        Assert.Equal(KeyshiftErrorCode.InvalidEnvelope, error.Code);
    }

    private static TestVector GetVector(int algorithmId) =>
        algorithmId == EnvelopeFormat.Aes256Gcm ? TestVector.Current : TestVector.ChaCha20;

    private static SecretKey Unwrap(byte[] kek, byte[] wrapped)
    {
        var dek = new byte[32];
        using var aes = new AesGcm(kek, 16);
        aes.Decrypt(wrapped.AsSpan(0, 12), wrapped.AsSpan(12, 32), wrapped.AsSpan(44), dek);
        var key = SecretKey.CreateEmpty();
        key.Import(dek);
        return key;
    }
}
