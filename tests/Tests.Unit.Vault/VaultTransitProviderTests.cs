using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed class VaultTransitProviderTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Send_Header_For_Vault_Agent_And_No_Cookies()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = static context =>
        {
            context.Response.Headers.SetCookie = "session=1";
            return Task.FromResult(false);
        };
        using var key = SecretKey.Generate();

        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);
        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);

        Assert.All(fixture.Server.Requests, static x =>
        {
            Assert.Contains("X-Vault-Request", x.Headers);
            Assert.DoesNotContain("Cookie", x.Headers);
        });
    }

    [Fact]
    public void Should_Zero_Request_With_Data_Key_When_It_Is_Disposed()
    {
        var request = TransitJson.CreateEncryptRequest(Enumerable.Repeat((byte)0xAB, 32).ToArray(), default);
        var buffer = request.Buffer;
        Assert.True(buffer.AsSpan().ContainsAnyExcept((byte)0));

        request.Dispose();

        Assert.False(buffer.AsSpan().ContainsAnyExcept((byte)0));
    }

    [Fact]
    [Trait("Acceptance", "T06")]
    public async Task Should_Not_Send_Request_When_Key_Is_Not_Mapped()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var key = SecretKey.Generate();

        foreach (var keyId in new[] { "unknown", TransitFixture.KeyName, "../sys/seal", "profile-key/../../x" })
        {
            var error = await Assert.ThrowsAsync<KeyProviderException>(
                () => fixture.Provider.WrapAsync(key, TransitFixture.Context() with { KeyId = keyId }, Ct));
            Assert.Equal(KeyshiftErrorCode.KeyUnavailable, error.Code);
        }

        Assert.Empty(fixture.Server.Requests);
    }

    [Fact]
    [Trait("Acceptance", "T06")]
    public async Task Should_Not_Send_Request_When_Wrapped_Key_Is_Not_Transit_Ciphertext()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var key = SecretKey.CreateEmpty();

        await Assert.ThrowsAsync<KeyProviderException>(
            () => fixture.Provider.UnwrapAsync("vault:v1:"u8.ToArray(), key, TransitFixture.Context(), Ct));
        await Assert.ThrowsAsync<KeyProviderException>(
            () => fixture.Provider.UnwrapAsync(new byte[60], key, TransitFixture.Context(), Ct));

        Assert.Empty(fixture.Server.Requests);
    }

    [Fact]
    public async Task Should_Substitute_Tenant_When_Key_Is_Template()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x => x.Keys.Add(
            new VaultTransitKeyOptions { KeyId = "p-{tenant}", TransitKeyName = "profile_{tenant}" }));
        const string tenant = "00112233445566778899aabbccddeeff";
        fixture.Server.AddKey($"profile_{tenant}");
        using var key = SecretKey.Generate();

        await fixture.Provider.WrapAsync(key, TransitFixture.Context() with { KeyId = $"p-{tenant}" }, Ct);

        Assert.Equal($"/v1/transit/encrypt/profile_{tenant}", Assert.Single(fixture.Server.Requests).Path);
        await Assert.ThrowsAsync<KeyProviderException>(() => fixture.Provider.WrapAsync(
            key, TransitFixture.Context() with { KeyId = "p-00112233445566778899AABBCCDDEEFF" }, Ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Prefer_Exact_Entry_When_Template_Also_Matches(bool isExactFirst)
    {
        const string keyId = "p-00112233445566778899aabbccddeeff";
        var exact = new VaultTransitKeyOptions { KeyId = keyId, TransitKeyName = "exact" };
        var template = new VaultTransitKeyOptions { KeyId = "p-{tenant}", TransitKeyName = "p_{tenant}" };
        await using var fixture = await TransitFixture.StartAsync(Ct, x =>
        {
            x.Keys.Add(isExactFirst ? exact : template);
            x.Keys.Add(isExactFirst ? template : exact);
        });
        fixture.Server.AddKey("exact");
        using var key = SecretKey.Generate();

        await fixture.Provider.WrapAsync(key, TransitFixture.Context() with { KeyId = keyId }, Ct);

        Assert.Equal("/v1/transit/encrypt/exact", Assert.Single(fixture.Server.Requests).Path);
    }

    [Theory]
    [InlineData("profile-key", true)]
    [InlineData("unknown", false)]
    [InlineData("profile_key.v1", false)]
    [InlineData("p-00112233445566778899aabbccddeeff", true)]
    [InlineData("p-00112233445566778899AABBCCDDEEFF", false)]
    [InlineData("p-{tenant}", true)]
    [InlineData("q-{tenant}", false)]
    [InlineData("p-{tenant}-x", false)]
    [InlineData("one-{tenant}-key", true)]
    [InlineData("one-{tenant}", false)]
    [InlineData("two-{tenant}-key", false)]
    [InlineData("s-a{tenant}", true)]
    [InlineData("t-{tenant}b", true)]
    [InlineData("t-{tenant}z", false)]
    [InlineData("s-z{tenant}", false)]
    public async Task Should_Answer_Without_Request_When_Asked_About_Route(string keyId, bool expected)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x =>
        {
            x.Keys.Add(new VaultTransitKeyOptions { KeyId = "p-{tenant}", TransitKeyName = "p_{tenant}" });
            x.Keys.Add(new VaultTransitKeyOptions
            {
                // One tenant of a policy template is described separately.
                KeyId = "one-00112233445566778899aabbccddeeff-key",
                TransitKeyName = "one",
            });
            x.Keys.Add(new VaultTransitKeyOptions { KeyId = "two-00112233445566778899aabbccddeegg-key", TransitKeyName = "two" });
            x.Keys.Add(new VaultTransitKeyOptions { KeyId = "s-{tenant}a", TransitKeyName = "s_{tenant}" });
            x.Keys.Add(new VaultTransitKeyOptions { KeyId = "t-b{tenant}", TransitKeyName = "t_b_{tenant}" });
        });

        Assert.Equal(expected, Assert.IsType<IKeyRouteValidator>(fixture.Provider, exactMatch: false).CanServe(keyId));
        Assert.Empty(fixture.Server.Requests);
    }

    [Theory]
    [Trait("Acceptance", "T10")]
    [InlineData(true, new[] { "encrypt", "decrypt", "encrypt", "decrypt", "encrypt" })]
    [InlineData(false, new[] { "encrypt", "rewrap", "rewrap" })]
    public async Task Should_Update_Wrapped_Key_Only_When_Transit_Key_Is_Rotated(bool contextBinding, string[] operations)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, x =>
        {
            x.EnableRewrap = true;
            x.Keys[0].ContextBinding = contextBinding;
        });
        using var key = SecretKey.Generate();
        var context = TransitFixture.Context();
        var wrapped = await fixture.Provider.WrapAsync(key, context, Ct);

        var before = await fixture.Provider.RewrapAsync(wrapped, context, Ct);
        fixture.Server.RotateKey(TransitFixture.KeyName);
        var after = await fixture.Provider.RewrapAsync(wrapped, context, Ct);

        Assert.False(before.IsChanged);
        Assert.True(after.IsChanged);
        Assert.True(after.WrappedKey.Span.StartsWith("vault:v2:"u8));
        Assert.Equal(operations, fixture.Server.Requests.Select(static x => x.Path.Split('/')[3]));
        using var unwrapped = SecretKey.CreateEmpty();
        await fixture.Provider.UnwrapAsync(after.WrappedKey, unwrapped, context, Ct);
        Assert.Equal(key.DangerousGetBuffer().ToArray(), unwrapped.DangerousGetBuffer().ToArray());
    }

    [Fact]
    public async Task Should_Refuse_Rewrap_When_It_Is_Not_Enabled()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);

        Assert.Equal(ProviderCapabilities.ContextBinding | ProviderCapabilities.Batch | ProviderCapabilities.SearchIndex, fixture.Provider.Capabilities);
        await Assert.ThrowsAsync<NotSupportedException>(
            () => fixture.Provider.RewrapAsync("vault:v1:AAAA"u8.ToArray(), TransitFixture.Context(), Ct));
    }

    [Fact]
    public async Task Should_Fail_Closed_When_Binding_Is_Required_But_Missing()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var key = SecretKey.Generate();

        await Assert.ThrowsAsync<ArgumentException>(
            () => fixture.Provider.WrapAsync(key, new WrapContext(TransitFixture.KeyId), Ct));
        Assert.Empty(fixture.Server.Requests);
    }
}
