using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Unit.Testing;

public sealed class InMemoryKeyWrappingProviderTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Read_Old_Version_And_Rewrap_When_Key_Is_Rotated()
    {
        var provider = new InMemoryKeyWrappingProvider("kms").AddKey("key");
        var context = new WrapContext("key");
        using var key = SecretKey.Generate();
        var old = await provider.WrapAsync(key, context, Ct);

        provider.RotateKey("key");
        var rewrapped = await provider.RewrapAsync(old, context, Ct);

        Assert.True(rewrapped.IsChanged);
        foreach (var wrapped in new[] { old, rewrapped.WrappedKey })
        {
            using var unwrapped = SecretKey.CreateEmpty();
            await provider.UnwrapAsync(wrapped, unwrapped, context, Ct);
            Assert.Equal(key.DangerousGetBuffer(), unwrapped.DangerousGetBuffer());
        }

        Assert.False((await provider.RewrapAsync(rewrapped.WrappedKey, context, Ct)).IsChanged);
    }

    [Theory]
    [InlineData("key", true)]
    [InlineData("missing", false)]
    [InlineData("p-{tenant}-x", true)]
    [InlineData("p-{tenant}", false)]
    [InlineData("q-{tenant}-x", false)]
    [InlineData("p-{tenant}-y", false)]
    [InlineData("z-{tenant}-x", false)]
    public void Should_Know_Its_Keys_When_Asked_About_Route(string keyId, bool expected)
    {
        var provider = new InMemoryKeyWrappingProvider("kms")
            .AddKey("key")
            .AddKey("p-00112233445566778899aabbccddeeff-x")
            .AddKey("z-00112233445566778899aabbccddeegg-x");

        Assert.Equal(expected, provider.CanServe(keyId));
    }

    [Fact]
    public void Should_Reject_Key_When_It_Is_Duplicated_Unknown_Or_Has_Wrong_Size()
    {
        var provider = new InMemoryKeyWrappingProvider("kms").AddKey("key");

        Assert.Throws<ArgumentException>(() => provider.AddKey("key"));
        Assert.Throws<ArgumentException>(() => provider.AddKey("short", new byte[16]));
        Assert.Throws<KeyNotFoundException>(() => provider.RotateKey("missing"));
        Assert.Throws<ArgumentException>(() => new KeyWrapPaddedProvider("kms").AddKey("a").AddKey("a"));
    }
}
