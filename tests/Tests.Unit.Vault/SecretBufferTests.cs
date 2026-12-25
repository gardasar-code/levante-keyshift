using System.Text;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>Buffers with a token or a response: they must hold nothing after a failed read.</summary>
public sealed class SecretBufferTests : IDisposable
{
    private const string Secret = "secret-token";

    private readonly VaultTelemetry _telemetry = new("vault-a", null);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _telemetry.Dispose();

    [Theory]
    [InlineData(Secret, false, null)]
    [InlineData("two\nlines", false, typeof(KeyProviderException))]
    [InlineData(Secret, true, typeof(IOException))]
    public void Should_Zero_Token_Buffer_When_Read_Ends(string content, bool isBroken, Type? expected)
    {
        var source = new TokenFileSource("unused", TimeSpan.Zero, TimeProvider.System, _telemetry);
        using var stream = new BodyStream(content, isBroken ? new IOException() : null);
        var buffer = new byte[64];

        var error = Record.Exception(() => source.Read(stream, buffer, null, default, 0));

        Assert.Equal(expected, error?.GetType());
        Assert.True(stream.IsRead);
        Assert.False(buffer.AsSpan().ContainsAnyExcept((byte)0));
    }

    [Theory]
    [InlineData(64, typeof(IOException))]
    [InlineData(64, typeof(OperationCanceledException))]
    [InlineData(4, typeof(KeyProviderException))]
    public async Task Should_Zero_Response_Buffer_When_Body_Is_Not_Returned(int maxSize, Type expected)
    {
        var failure = expected == typeof(KeyProviderException) ? null : (Exception)Activator.CreateInstance(expected)!;
        await using var stream = new BodyStream(Secret, failure);
        using var content = new StreamContent(stream);

        var error = await Record.ExceptionAsync(() => TransitClient.ReadBodyAsync(content, maxSize, Ct));

        Assert.Equal(expected, error?.GetType());
        Assert.True(stream.IsRead);
        Assert.Equal(maxSize + 1, stream.Destination.Length);
        Assert.False(stream.Destination.Span.ContainsAnyExcept((byte)0));
    }

    /// <summary>Gives the text in one read, then fails or ends. Remembers the buffer it was read into.</summary>
    private sealed class BodyStream(string text, Exception? failure) : MemoryStream(Encoding.UTF8.GetBytes(text))
    {
        public override bool CanSeek => false;

        public bool IsRead { get; private set; }

        public Memory<byte> Destination { get; private set; }

        public override int Read(Span<byte> buffer)
        {
            var count = base.Read(buffer);
            IsRead |= count > 0;
            return count == 0 && failure is not null ? throw failure : count;
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!IsRead)
            {
                Destination = buffer;
            }

            return ValueTask.FromResult(Read(buffer.Span));
        }
    }
}
