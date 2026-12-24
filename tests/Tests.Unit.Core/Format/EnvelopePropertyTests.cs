using System.Text;
using FsCheck;
using FsCheck.Fluent;
using Levante.Keyshift.Format;
using Levante.Keyshift.Tests.Fuzzing;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

/// <summary>
/// Properties of every envelope the writer can produce. The inputs differ in each run; a failure prints the envelope and
/// the seed that repeats it.
/// </summary>
public sealed class EnvelopePropertyTests
{
    [Fact]
    public void Should_Read_Same_Fields_When_Envelope_Is_Written() =>
        Prop.ForAll(Envelopes(), static x =>
        {
            var actual = EnvelopeReader.Read(x.Bytes);

            // An empty ciphertext is not written, so the reader has no position for it.
            Assert.Equal(x.Layout with { Ciphertext = default }, actual with { Ciphertext = default });
            Assert.Equal(x.Bytes[x.Layout.Ciphertext], x.Bytes[actual.Ciphertext]);
            Assert.Equal(x.ProviderId, Encoding.ASCII.GetString(x.Bytes[actual.ProviderId]));
            Assert.Equal(x.KeyId, Encoding.ASCII.GetString(x.Bytes[actual.KeyId]));
            Assert.Equal(x.WrappedKey, x.Bytes[actual.WrappedKey]);
            EnvelopeTarget.Run(x.Bytes);
        }).QuickCheckThrowOnFailure();

    [Fact]
    public void Should_Reject_Envelope_When_End_Is_Missing() =>
        Prop.ForAll(Envelopes(), Gen.Choose(0, int.MaxValue).ToArbitrary(), static (x, cut) =>
        {
            Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read(x.Bytes.AsSpan(0, cut % x.Bytes.Length)));
        }).QuickCheckThrowOnFailure();

    [Fact]
    public void Should_Reject_Envelope_When_Bytes_Are_Appended() =>
        Prop.ForAll(Envelopes(), Bytes(1, 40).ToArbitrary(), static (x, tail) =>
        {
            Assert.Throws<EnvelopeFormatException>(() => EnvelopeReader.Read([.. x.Bytes, .. tail]));
        }).QuickCheckThrowOnFailure();

    private static Arbitrary<WrittenEnvelope> Envelopes() =>
        (from algorithm in Gen.Elements(EnvelopeFormat.Aes256Gcm, EnvelopeFormat.ChaCha20Poly1305)
         from provider in Ids()
         from key in Ids()
         from wrapped in Gen.OneOf(Bytes(1, 300), Bytes(EnvelopeFormat.MaxWrappedKeySize - 1, EnvelopeFormat.MaxWrappedKeySize))
         from ciphertextLength in Gen.OneOf(Gen.Constant(0), Gen.Choose(1, 300), Gen.Choose(16_380, 16_390))
         from fill in Gen.Choose(0, 255)
         select WrittenEnvelope.Create(algorithm, provider, key, wrapped, ciphertextLength, (byte)fill)).ToArbitrary();

    private static Gen<string> Ids() =>
        from length in Gen.Choose(0, EnvelopeFormat.MaxIdSize - 1)
        from first in Gen.Elements("abcdefghijklmnopqrstuvwxyz".ToCharArray())
        from rest in Gen.Elements("abcdefghijklmnopqrstuvwxyz0123456789-".ToCharArray()).ArrayOf(length)
        select first + new string(rest);

    private static Gen<byte[]> Bytes(int minimum, int maximum) =>
        from length in Gen.Choose(minimum, maximum)
        from data in Gen.Choose(0, 255).Select(static x => (byte)x).ArrayOf(length)
        select data;

    private sealed record WrittenEnvelope(byte[] Bytes, EnvelopeLayout Layout, string ProviderId, string KeyId, byte[] WrappedKey)
    {
        public static WrittenEnvelope Create(
            int algorithm, string provider, string key, byte[] wrapped, int ciphertextLength, byte fill)
        {
            var bytes = new byte[EnvelopeWriter.GetSize(provider.Length, key.Length, wrapped.Length, ciphertextLength)];
            var layout = EnvelopeWriter.WriteFrame(
                bytes, algorithm, Encoding.ASCII.GetBytes(provider), Encoding.ASCII.GetBytes(key), wrapped, ciphertextLength);
            foreach (var range in new[] { layout.Nonce, layout.Ciphertext, layout.Tag, layout.Commitment })
            {
                bytes.AsSpan(range).Fill(fill);
            }

            return new WrittenEnvelope(bytes, layout, provider, key, wrapped);
        }

        /// <summary>The input as <c>Tests.Fuzzing --replay</c> and the test vectors take it.</summary>
        public override string ToString() => Convert.ToHexString(Bytes);
    }
}
