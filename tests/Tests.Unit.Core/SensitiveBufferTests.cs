namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class SensitiveBufferTests
{
    [Fact]
    [Trait("Acceptance", "T15")]
    public void Should_Zero_Data_And_Reject_Access_When_Disposed()
    {
        var buffer = new SensitiveBuffer(4);
        "data"u8.CopyTo(buffer.WritableSpan);
        var retained = buffer.Memory;

        buffer.Dispose();
        buffer.Dispose();

        Assert.Equal(new byte[4], retained.ToArray());
        Assert.Equal(4, buffer.Length);
        Assert.Throws<ObjectDisposedException>(() => buffer.Memory);
        Assert.Throws<ObjectDisposedException>(() => buffer.Span.Length);
    }

    [Fact]
    public void Should_Recognize_Signature_When_Checking_Data()
    {
        Assert.True(EnvelopeFormat.IsEnvelope([0x4B, 0x53, 0x01, 0x00, 0xFF]));
        Assert.False(EnvelopeFormat.IsEnvelope([0x4B, 0x53, 0x01]));
        Assert.False(EnvelopeFormat.IsEnvelope([0x08, 0x01, 0x10, 0x01]));
        Assert.False(EnvelopeFormat.IsEnvelope([]));
    }
}
