using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Unit.Testing;

public sealed class TestSecretKeyTests
{
    [Fact]
    public async Task Should_Unwrap_Known_Key_When_Adapter_Is_Called_Directly()
    {
        var ct = TestContext.Current.CancellationToken;
        byte[] value = [.. Enumerable.Range(0, SecretKey.Size).Select(static x => (byte)x)];
        var provider = new InMemoryKeyWrappingProvider("direct").AddKey("key");
        var context = new WrapContext("key", default);
        using var key = TestSecretKey.Create(value);
        using var unwrapped = TestSecretKey.CreateEmpty();

        await provider.UnwrapAsync(await provider.WrapAsync(key, context, ct), unwrapped, context, ct);

        Assert.Equal(value, Copy(unwrapped));
    }

    [Fact]
    public void Should_Create_Different_Keys_When_They_Are_Random()
    {
        using var first = TestSecretKey.Generate();
        using var second = TestSecretKey.Generate();

        Assert.NotEqual(Copy(first), Copy(second));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Should_Throw_When_Length_Of_Known_Key_Is_Wrong(int length) =>
        Assert.Throws<ArgumentException>(() => TestSecretKey.Create(new byte[length]));

    private static byte[] Copy(SecretKey key)
    {
        var copy = new byte[SecretKey.Size];
        key.Read(copy, static (bytes, target) => bytes.CopyTo(target));
        return copy;
    }
}
