using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace Levante.Keyshift.Tests.Unit.Vault;

[Trait("Acceptance", "T09")]
public sealed class TokenFileTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");
    private readonly VaultTelemetry _telemetry = new("vault-a", null);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _telemetry.Dispose();
        _directory.Delete(recursive: true);
    }

    [Fact]
    public async Task Should_Use_New_Token_When_Server_Rejects_Old_One()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x => x.TokenRefreshInterval = TimeSpan.FromHours(1));
        fixture.Server.Tokens["token-1"] = 0;
        await WrapAsync(fixture.Provider);

        fixture.Server.Tokens.Clear();
        fixture.Server.Tokens["token-2"] = 0;
        await File.WriteAllTextAsync(fixture.TokenFile, "token-2", Ct);
        await WrapAsync(fixture.Provider);
        await WrapAsync(fixture.Provider);

        Assert.Equal(["token-1", "token-1", "token-2", "token-2"], fixture.Server.Requests.Select(static x => x.Token));
    }

    [Fact]
    public void Should_Check_File_Only_After_Interval_When_Token_Changes()
    {
        var time = new FakeTimeProvider();
        var path = Write("token", "first");
        var source = new TokenFileSource(path, TimeSpan.FromSeconds(10), time, _telemetry);
        Assert.Equal("first", source.GetToken());

        File.WriteAllText(path, "second");
        File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddMinutes(1));
        Assert.Equal("first", source.GetToken());
        time.Advance(TimeSpan.FromSeconds(10));

        Assert.Equal("second", source.GetToken());
    }

    [Fact]
    public void Should_Keep_Last_Token_When_File_Temporarily_Disappears()
    {
        var time = new FakeTimeProvider();
        var path = Write("token", "first");
        var source = new TokenFileSource(path, TimeSpan.Zero, time, _telemetry);
        Assert.Equal("first", source.GetToken());

        File.Delete(path);

        Assert.Equal("first", source.GetToken());
        Assert.False(source.TryRefresh("first"));
    }

    [Fact]
    public void Should_Follow_New_Target_When_Kubernetes_Swaps_Symbolic_Link()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Symbolic links on Windows require a separate privilege.");
        var modifiedAt = DateTime.UtcNow.AddHours(-1);
        foreach (var version in new[] { "v1", "v2" })
        {
            Directory.CreateDirectory(Path.Combine(_directory.FullName, version));
            var file = Write(Path.Combine(version, "token"), $"token-{version}");
            File.SetLastWriteTimeUtc(file, version == "v1" ? modifiedAt : modifiedAt.AddMinutes(1));
        }

        var data = Path.Combine(_directory.FullName, "..data");
        Directory.CreateSymbolicLink(data, "v1");
        var path = Path.Combine(_directory.FullName, "token");
        File.CreateSymbolicLink(path, Path.Combine("..data", "token"));
        var source = new TokenFileSource(path, TimeSpan.Zero, TimeProvider.System, _telemetry);
        Assert.Equal("token-v1", source.GetToken());

        Directory.Delete(data);
        Directory.CreateSymbolicLink(data, "v2");

        Assert.Equal("token-v2", source.GetToken());
    }

    [Theory]
    [InlineData("")]
    [InlineData(" \n")]
    [InlineData("two\nlines")]
    [InlineData("токен")]
    public void Should_Reject_Token_When_It_Could_Break_Http_Header(string content)
    {
        var source = new TokenFileSource(Write("token", content), TimeSpan.Zero, TimeProvider.System, _telemetry);

        var error = Assert.Throws<KeyProviderException>(source.GetToken);

        Assert.Equal((KeyshiftErrorCode.ProviderUnavailable, true), (error.Code, error.IsTransient));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(20_000)]
    public void Should_Not_Show_File_Content_When_Token_Is_Rejected(int length)
    {
        var content = "marker" + new string('a', length) + (length == 1 ? "\nmarker" : "");
        var source = new TokenFileSource(Write("token", content), TimeSpan.Zero, TimeProvider.System, _telemetry);

        var error = Assert.Throws<KeyProviderException>(source.GetToken);

        Assert.DoesNotContain("marker", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Should_Count_Failed_Reload_Once_Per_Interval_When_File_Is_Missing()
    {
        using var reloads = new VaultMetrics("keyshift.vault.reloads");
        var time = new FakeTimeProvider();
        await using var fixture = await TransitFixture.StartAsync(
            Ct, static x => x.TokenRefreshInterval = TimeSpan.FromSeconds(10), x => Register(x, reloads, time));
        await WrapAsync(fixture.Provider);
        File.Delete(fixture.TokenFile);

        await WrapAsync(fixture.Provider);
        Assert.Empty(reloads.Measurements);
        foreach (var _ in Enumerable.Range(0, 2))
        {
            time.Advance(TimeSpan.FromSeconds(10));
            await WrapAsync(fixture.Provider);
            await WrapAsync(fixture.Provider);
        }

        await File.WriteAllTextAsync(fixture.TokenFile, "token-2", Ct);
        time.Advance(TimeSpan.FromSeconds(10));
        await WrapAsync(fixture.Provider);
        await WrapAsync(fixture.Provider);

        const string failed = "kind=token outcome=failed provider.id=vault-a";
        Assert.Equal([failed, failed, "kind=token outcome=applied provider.id=vault-a"], reloads.Measurements);
        Assert.Equal("token-2", fixture.Server.Requests.Last().Token);
    }

    [Fact]
    public async Task Should_Not_Count_Reload_When_File_Content_Is_The_Same()
    {
        using var reloads = new VaultMetrics("keyshift.vault.reloads");
        await using var fixture = await TransitFixture.StartAsync(
            Ct, static x => x.TokenRefreshInterval = TimeSpan.Zero, reloads.Register);
        await WrapAsync(fixture.Provider);
        await WrapAsync(fixture.Provider);

        File.SetLastWriteTimeUtc(fixture.TokenFile, DateTime.UtcNow.AddMinutes(1));
        await WrapAsync(fixture.Provider);
        fixture.Server.Tokens["other"] = 0;
        await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture.Provider));

        Assert.Empty(reloads.Measurements);
    }

    [Theory]
    [InlineData("token-2", "applied")]
    [InlineData("two\nlines", "failed")]
    public async Task Should_Count_Reload_When_Server_Rejects_Token_And_File_Is_Changed(string content, string outcome)
    {
        using var reloads = new VaultMetrics("keyshift.vault.reloads");
        await using var fixture = await TransitFixture.StartAsync(
            Ct, static x => x.TokenRefreshInterval = TimeSpan.FromHours(1), reloads.Register);
        await WrapAsync(fixture.Provider);
        fixture.Server.Tokens["token-2"] = 0;
        await File.WriteAllTextAsync(fixture.TokenFile, content, Ct);

        var error = await Record.ExceptionAsync(() => WrapAsync(fixture.Provider));

        Assert.Equal(outcome == "failed", error is KeyProviderException);
        Assert.Equal([$"kind=token outcome={outcome} provider.id=vault-a"], reloads.Measurements);
    }

    [Fact]
    public async Task Should_Not_Mix_Credentials_When_Two_Providers_Work_In_Parallel()
    {
        await using var a = await TransitFixture.StartAsync(Ct, static x => x.Namespace = "team-a", token: "token-a");
        await using var b = await TransitFixture.StartAsync(Ct, providerId: "vault-b", token: "token-b");
        var services = new ServiceCollection();
        Register(services, "vault-a", a, "team-a");
        Register(services, "vault-b", b, null);
        await using var root = services.BuildServiceProvider();
        var providers = root.GetServices<IKeyWrappingProvider>().ToArray();

        await Task.WhenAll(Enumerable.Range(0, 40).Select(i => WrapAsync(providers[i % 2])));

        Assert.Equal(["vault-a", "vault-b"], providers.Select(static x => x.ProviderId));
        Assert.Equal(20, a.Server.Requests.Count);
        Assert.All(a.Server.Requests, static x => Assert.Equal(("token-a", "team-a"), (x.Token, x.Namespace)));
        Assert.All(b.Server.Requests, static x => Assert.Equal(("token-b", ""), (x.Token, x.Namespace)));
    }

    private static void Register(IServiceCollection services, VaultMetrics metrics, TimeProvider time)
    {
        metrics.Register(services);
        services.AddSingleton(time);
    }

    private static void Register(IServiceCollection services, string providerId, TransitFixture fixture, string? ns) =>
        services.AddKeyshiftVaultTransit(providerId, options =>
        {
            options.Address = fixture.Server.Address;
            options.AllowInsecureHttp = true;
            options.Namespace = ns;
            options.TokenFile = fixture.TokenFile;
            options.Keys.Add(new VaultTransitKeyOptions { KeyId = TransitFixture.KeyId, TransitKeyName = TransitFixture.KeyName });
        });

    private static async Task WrapAsync(IKeyWrappingProvider provider)
    {
        using var key = SecretKey.Generate();
        await provider.WrapAsync(key, TransitFixture.Context(), Ct);
    }

    private string Write(string name, string content)
    {
        var path = Path.Combine(_directory.FullName, name);
        File.WriteAllText(path, content);
        return path;
    }
}
