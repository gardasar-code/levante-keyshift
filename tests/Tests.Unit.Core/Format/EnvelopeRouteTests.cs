using System.Text;
using Levante.Keyshift.Wire.V1;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

public sealed class EnvelopeRouteTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Return_Written_Route_Without_Kms_Call_When_Envelope_Is_Valid()
    {
        using var keyshift = new TestKeyshift();
        var envelope = await keyshift.Encryptor.EncryptAsync(new byte[] { 1 }, TestKeyshift.Context, Ct);
        var calls = keyshift.KmsA.Calls;

        var route = EnvelopeFormat.ReadUnverifiedRoute(envelope);

        Assert.Equal(("kms-a", TestKeyshift.Key, EnvelopeFormat.Aes256Gcm), (route.ProviderId, route.KeyId, route.AlgorithmId));
        Assert.Equal(calls, keyshift.KmsA.Calls);
    }

    [Fact]
    public void Should_Return_Route_Of_Second_Cipher_When_Vector_Uses_It()
    {
        var (providerId, _, envelope) = TestVector.ChaCha20.Samples[1];

        var route = EnvelopeFormat.ReadUnverifiedRoute(envelope);

        Assert.Equal((providerId, "test-key", EnvelopeFormat.ChaCha20Poly1305), (route.ProviderId, route.KeyId, route.AlgorithmId));
    }

    [Fact]
    public void Should_Be_Equal_Only_When_Whole_Route_Matches()
    {
        var first = EnvelopeFormat.ReadUnverifiedRoute(TestVector.Current.Samples[0].Envelope);

        Assert.Equal(first, EnvelopeFormat.ReadUnverifiedRoute(TestVector.Current.Samples[0].Envelope));
        Assert.NotEqual(first, EnvelopeFormat.ReadUnverifiedRoute(TestVector.Current.Samples[1].Envelope));
        Assert.NotEqual(first, EnvelopeFormat.ReadUnverifiedRoute(TestVector.ChaCha20.Samples[0].Envelope));
    }

    [Fact]
    public void Should_Reject_When_Envelope_Is_Truncated()
    {
        var envelope = TestVector.Current.Samples[0].Envelope;

        var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeFormat.ReadUnverifiedRoute(envelope.AsSpan(0, envelope.Length - 1)));

        Assert.Equal(KeyshiftErrorCode.InvalidEnvelope, error.Code);
    }

    [Fact]
    public void Should_Not_Show_Names_When_Route_Is_Printed()
    {
        Assert.Equal("EnvelopeRoute", EnvelopeFormat.ReadUnverifiedRoute(TestVector.Current.Samples[0].Envelope).ToString());
    }

    [Fact]
    public void Should_Have_Empty_Names_When_Route_Is_Default()
    {
        EnvelopeRoute route = default;

        Assert.Equal((string.Empty, string.Empty, 0), (route.ProviderId, route.KeyId, route.AlgorithmId));
    }

    [Fact]
    public async Task Should_Return_Wrapped_Key_Without_Kms_Call_When_Envelope_Is_Valid()
    {
        using var keyshift = new TestKeyshift();
        var envelope = await keyshift.Encryptor.EncryptAsync(new byte[] { 1 }, TestKeyshift.Context, Ct);
        var calls = keyshift.KmsA.Calls;

        var isPartOfEnvelope = envelope.AsSpan().Overlaps(EnvelopeFormat.ReadUnverifiedWrappedKey(envelope));

        Assert.True(isPartOfEnvelope);
        Assert.Equal(
            Envelope.Parser.ParseFrom(envelope, 4, envelope.Length - 4).WrappedDek.ToByteArray(),
            EnvelopeFormat.ReadUnverifiedWrappedKey(envelope).ToArray());
        Assert.Equal(calls, keyshift.KmsA.Calls);
    }

    [Theory]
    [InlineData(KeyshiftErrorCode.InvalidEnvelope)]
    [InlineData(KeyshiftErrorCode.UnsupportedFormat)]
    public void Should_Not_Show_Wrapped_Key_When_Envelope_Is_Rejected(KeyshiftErrorCode code)
    {
        var envelope = TestVector.Current.Samples[0].Envelope.ToArray();
        var wrappedKey = EnvelopeFormat.ReadUnverifiedWrappedKey(envelope).ToArray();
        if (code == KeyshiftErrorCode.UnsupportedFormat)
        {
            envelope[2]++;
        }
        else
        {
            envelope = envelope[..^1];
        }

        var error = Assert.Throws<EnvelopeFormatException>(() => EnvelopeFormat.ReadUnverifiedWrappedKey(envelope).Length);

        Assert.Equal(code, error.Code);
        Assert.Null(error.InnerException);
        Assert.DoesNotContain(Encoding.Latin1.GetString(wrappedKey), error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToBase64String(wrappedKey), error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain(Convert.ToHexString(wrappedKey), error.ToString(), StringComparison.OrdinalIgnoreCase);
    }
}
