using NSubstitute;

namespace Levante.Keyshift.Tests.Unit.Core;

/// <summary>Applications must be able to replace the encryptor in their own tests with the public API only.</summary>
public sealed class TestDoubleTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Return_Prepared_Data_When_Encryptor_Is_Replaced()
    {
        byte[] source = [1, 2, 3];
        var error = new EnvelopeFormatException(KeyshiftErrorCode.InvalidEnvelope, "test");
        var encryptor = Substitute.For<IEnvelopeEncryptor>();
        encryptor.DecryptAsync(default, default, Ct).ReturnsForAnyArgs(SensitiveBuffer.CopyFrom(source));
        encryptor.DecryptBatchAsync([], Ct).ReturnsForAnyArgs(new DecryptBatchResult(
            [new DecryptItemResult(SensitiveBuffer.CopyFrom(source)), new DecryptItemResult(error)]));

        using var single = await encryptor.DecryptAsync(default, default, Ct);
        var batch = await encryptor.DecryptBatchAsync([], Ct);
        source[0] = 9;

        Assert.Equal<byte>([1, 2, 3], single.Memory.ToArray());
        Assert.Equal([true, false], batch.Select(static x => x.IsSuccess));
        Assert.Same(error, batch[1].Error);
        var plaintext = batch[0].Plaintext!;
        Assert.Equal<byte>([1, 2, 3], plaintext.Memory.ToArray());
        batch.Dispose();
        Assert.Throws<ObjectDisposedException>(() => plaintext.Length + plaintext.Span.Length);
    }

    [Fact]
    public void Should_Copy_List_When_Batch_Result_Is_Created()
    {
        var items = new List<DecryptItemResult> { new(SensitiveBuffer.CopyFrom([1])) };
        using var result = new DecryptBatchResult(items);

        items.Clear();

        Assert.Single(result);
    }

    [Fact]
    public void Should_Reject_Null_When_Result_Is_Created()
    {
        Assert.Throws<ArgumentNullException>(static () => new DecryptItemResult((SensitiveBuffer)null!));
        Assert.Throws<ArgumentNullException>(static () => new DecryptItemResult((KeyshiftException)null!));
        Assert.Throws<ArgumentException>(static () => new DecryptBatchResult(new DecryptItemResult[] { null! }));
        Assert.Throws<ArgumentNullException>(static () => new DecryptBatchResult((IReadOnlyList<DecryptItemResult>)null!));
    }
}
