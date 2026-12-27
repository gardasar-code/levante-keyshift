using System.Text;
using Levante.Keyshift.Format;
using NSubstitute;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class StringEncryptionTests : IDisposable
{
    private readonly TestKeyshift _keyshift = new();

    public static TheoryData<string> Texts => ["", "user@example.invalid", "Привет, ñ и 漢字", "👩‍🚀🇦🇲", "\0\uFEFF\uFFFD\r\n"];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static EncryptionContext Context => TestKeyshift.Context;

    private IEnvelopeEncryptor Encryptor => _keyshift.Encryptor;

    public void Dispose() => _keyshift.Dispose();

    [Theory]
    [MemberData(nameof(Texts))]
    public async Task Should_Round_Trip_And_Match_Byte_Methods_When_String_Is_Valid(string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);

        var fromText = await Encryptor.EncryptStringAsync(text, Context, Ct);
        var fromBytes = await Encryptor.EncryptAsync(bytes, Context, Ct);

        Assert.Equal(text, await Encryptor.DecryptStringAsync(fromText, Context, Ct));
        Assert.Equal(text, await Encryptor.DecryptStringAsync(fromBytes, Context, Ct));
        using var read = await Encryptor.DecryptAsync(fromText, Context, Ct);
        Assert.Equal(bytes, read.Span.ToArray());
        Assert.Equal(fromBytes.Length, fromText.Length);
    }

    /// <summary>The surrogate is a number: an attribute stores strings in UTF-8 and would lose it.</summary>
    [Theory]
    [InlineData("secret", 0xD83D, "")]
    [InlineData("", 0xDE80, "secret")]
    [InlineData("sec", 0xD83D, "ret")]
    public async Task Should_Reject_Without_Disclosure_When_Surrogate_Is_Unpaired(string before, int surrogate, string after)
    {
        var text = $"{before}{(char)surrogate}{after}";

        var exception = await Assert.ThrowsAsync<ArgumentException>(
            nameof(text), () => Encryptor.EncryptStringAsync(text, Context, Ct));

        AssertNoData(exception);
        Assert.Equal(0, _keyshift.KmsA.Calls);
    }

    [Theory]
    [InlineData(new byte[] { 0xFF })]
    [InlineData(new byte[] { 0x61, 0xC3 })]
    [InlineData(new byte[] { 0xC0, 0x80 })]
    [InlineData(new byte[] { 0xED, 0xA0, 0x80 })]
    public async Task Should_Reject_Without_Disclosure_When_Data_Is_Not_Utf8(byte[] data)
    {
        var envelope = await Encryptor.EncryptAsync(data, Context, Ct);

        var exception = await Assert.ThrowsAsync<ArgumentException>(
            "envelope", () => Encryptor.DecryptStringAsync(envelope, Context, Ct));

        AssertNoData(exception);
    }

    [Fact]
    public async Task Should_Reject_When_Argument_Is_Null()
    {
        await Assert.ThrowsAsync<ArgumentNullException>("text", () => Encryptor.EncryptStringAsync(null!, Context, Ct));
        await Assert.ThrowsAsync<ArgumentNullException>(
            "encryptor", static () => ((IEnvelopeEncryptor)null!).EncryptStringAsync("", Context, Ct));
        await Assert.ThrowsAsync<ArgumentNullException>(
            "encryptor", static () => ((IEnvelopeEncryptor)null!).DecryptStringAsync(default, Context, Ct));
    }

    [Fact]
    public async Task Should_Count_Bytes_When_Size_Limit_Is_Checked()
    {
        // Two bytes per character.
        var text = new string('я', EnvelopeFormat.MaxPlaintextSize / 2);

        Assert.Equal(text, await Encryptor.DecryptStringAsync(await Encryptor.EncryptStringAsync(text, Context, Ct), Context, Ct));
        var exception = await Assert.ThrowsAsync<KeyshiftPolicyException>(
            () => Encryptor.EncryptStringAsync(text + "a", Context, Ct));

        Assert.Equal(KeyshiftErrorCode.PolicyViolation, exception.Code);
    }

    [Fact]
    public async Task Should_Fail_Authentication_When_Context_Differs()
    {
        var envelope = await Encryptor.EncryptStringAsync("data", Context, Ct);
        var other = EncryptionContext.Create(TestKeyshift.Tenant, TestKeyshift.Purpose, "other");

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => Encryptor.DecryptStringAsync(envelope, other, Ct));
    }

    [Theory]
    [InlineData("success")]
    [InlineData("error")]
    [InlineData("cancellation")]
    public async Task Should_Clear_Temporary_Copy_When_Encryption_Ends(string outcome)
    {
        ReadOnlyMemory<byte> copy = default;
        byte[] seen = [];
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var encryptor = Substitute.For<IEnvelopeEncryptor>();
        encryptor.EncryptAsync(default, default, Ct).ReturnsForAnyArgs(async call =>
        {
            copy = call.Arg<ReadOnlyMemory<byte>>();
            seen = copy.ToArray();
            if (outcome == "cancellation")
            {
                await cancellation.CancelAsync();
            }

            await Task.Yield();
            call.Arg<CancellationToken>().ThrowIfCancellationRequested();
            return outcome == "error" ? throw new KeyshiftPolicyException("test") : new byte[1];
        });

        var exception = await Record.ExceptionAsync(() => encryptor.EncryptStringAsync("secret", Context, cancellation.Token));

        Assert.Equal(
            outcome switch { "success" => null, "error" => typeof(KeyshiftPolicyException), _ => typeof(OperationCanceledException) },
            exception?.GetType());
        Assert.Equal("secret"u8.ToArray(), seen);
        Assert.Equal(new byte[6], copy.ToArray());
    }

    [Theory]
    [InlineData(new byte[] { 0x61 }, true)]
    [InlineData(new byte[] { 0xFF }, false)]
    public async Task Should_Dispose_Decrypted_Data_When_String_Is_Read(byte[] data, bool isText)
    {
        var buffer = SensitiveBuffer.CopyFrom(data);
        var memory = buffer.Memory;
        var encryptor = Substitute.For<IEnvelopeEncryptor>();
        encryptor.DecryptAsync(default, default, Ct).ReturnsForAnyArgs(buffer);

        var exception = await Record.ExceptionAsync(() => encryptor.DecryptStringAsync(default, Context, Ct));

        Assert.Equal(isText, exception is null);
        Assert.Equal(new byte[1], memory.ToArray());
        Assert.Throws<ObjectDisposedException>(() => buffer.Memory);
    }

    private static void AssertNoData(ArgumentException exception)
    {
        Assert.IsType<ArgumentException>(exception);
        Assert.StartsWith("LKS5106: ", exception.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("secret", exception.ToString(), StringComparison.Ordinal);
        Assert.Null(exception.InnerException);
        Assert.Empty(exception.Data);
    }
}
