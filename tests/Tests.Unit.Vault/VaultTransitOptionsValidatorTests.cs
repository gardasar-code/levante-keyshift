using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed class VaultTransitOptionsValidatorTests
{
    public static TheoryData<string, Action<VaultTransitOptions>> InvalidOptions => new()
    {
        { "LKS5401", static x => x.Address = null },
        { "LKS5401", static x => x.Address = new Uri("/relative", UriKind.Relative) },
        { "LKS5401", static x => x.Address = new Uri("https://vault.example.invalid/path") },
        { "LKS5401", static x => x.Address = new Uri("https://user:secret@vault.example.invalid") },
        { "LKS5402", static x => x.Address = new Uri("http://vault.example.invalid") },
        { "LKS5402", static x => (x.Address, x.AllowInsecureHttp) = (new Uri("ftp://vault.example.invalid"), true) },
        { "LKS5403", static x => x.Mount = "transit/../sys" },
        { "LKS5403", static x => x.Mount = "transit\n" },
        { "LKS5404", static x => x.Namespace = "a\r\nX-Evil: 1" },
        { "LKS5405", static x => x.TokenFile = " " },
        { "LKS5406", static x => x.CaCertificateFile = "/nonexistent/ca.crt" },
        { "LKS5416", static x => x.CertificateRevocationMode = (X509RevocationMode)42 },
        { "LKS5417", static x => x.ClientCertificateFile = "/nonexistent/tls.crt" },
        { "LKS5417", static x => x.ClientCertificateKeyFile = "/nonexistent/tls.key" },
        { "LKS5418", static x => (x.ClientCertificateFile, x.ClientCertificateKeyFile) = ("/nonexistent/tls.crt", "/nonexistent/tls.key") },
        { "LKS5419", static x => (x.ClientCertificateFile, x.AllowInsecureHttp) = ("/nonexistent/tls.crt", true) },
        { "LKS5407", static x => x.OperationTimeout = TimeSpan.Zero },
        { "LKS5407", static x => x.RetryBaseDelay = TimeSpan.FromSeconds(-1) },
        { "LKS5407", static x => x.TokenRefreshInterval = TimeSpan.FromSeconds(-1) },
        { "LKS5407", static x => x.TokenRefreshInterval = TimeSpan.FromHours(1) + TimeSpan.FromTicks(1) },
        { "LKS5408", static x => x.MaxConcurrency = 0 },
        { "LKS5408", static x => x.MaxRetries = 11 },
        { "LKS5409", static x => x.Keys.Clear() },
        { "LKS5410", static x => x.Keys[0].KeyId = "Bad_Id" },
        { "LKS5410", static x => x.Keys[0].KeyId = null! },
        { "LKS5411", static x => x.Keys[0].TransitKeyName = null! },
        { "LKS5411", static x => x.Keys[0].TransitKeyName = "a/b" },
        { "LKS5411", static x => x.Keys[0].TransitKeyName = "a..b" },
        { "LKS5411", static x => x.Keys[0].TransitKeyName = "a%2Fb" },
        { "LKS5412", static x => x.Keys[0].KeyId = "k-{tenant}" },
        { "LKS5413", static x => x.Keys.Add(new VaultTransitKeyOptions { KeyId = "key", TransitKeyName = "other" }) },
    };

    [Theory]
    [MemberData(nameof(InvalidOptions), DisableDiscoveryEnumeration = true)]
    public void Should_Report_Error_When_Option_Is_Invalid(string code, Action<VaultTransitOptions> change)
    {
        var options = CreateValid();
        change(options);

        var errors = VaultTransitOptionsValidator.Validate(options);

        Assert.Contains(errors, x => x.StartsWith(code, StringComparison.Ordinal));
        Assert.DoesNotContain("secret", string.Join(' ', errors), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not a certificate")]
    [InlineData("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----")]
    public void Should_Report_Error_When_Ca_File_Has_No_Certificate(string content)
    {
        var options = CreateValid();
        options.CaCertificateFile = Path.GetTempFileName();
        try
        {
            File.WriteAllText(options.CaCertificateFile, content);

            Assert.StartsWith("LKS5406", Assert.Single(VaultTransitOptionsValidator.Validate(options)), StringComparison.Ordinal);
        }
        finally
        {
            File.Delete(options.CaCertificateFile);
        }
    }

    [Fact]
    public void Should_Accept_Options_When_They_Are_Valid()
    {
        var options = CreateValid();
        options.Namespace = "admin/team/";
        options.Mount = "kms/transit";
        options.Keys.Add(new VaultTransitKeyOptions { KeyId = "k-{tenant}", TransitKeyName = "K_{tenant}.v1" });

        Assert.Empty(VaultTransitOptionsValidator.Validate(options));
    }

    [Theory]
    [InlineData("p-{tenant}a", "p-a{tenant}")]
    [InlineData("p-{tenant}0f-x", "p-0f{tenant}-x")]
    [InlineData("p-a{tenant}bc", "p-ad{tenant}c")]
    public void Should_Report_Both_Entries_When_Templates_Overlap(string first, string second)
    {
        foreach (var (left, right) in new[] { (first, second), (second, first) })
        {
            var error = Assert.Single(VaultTransitOptionsValidator.Validate(CreateWithKeys("key", left, right)));

            Assert.StartsWith("LKS5420: Keys[1] and Keys[2]", error, StringComparison.Ordinal);
            Assert.DoesNotContain("p-", error, StringComparison.Ordinal);
        }
    }

    [Theory]
    [InlineData("p-{tenant}", "q-{tenant}")]
    [InlineData("p-{tenant}", "p-a{tenant}")]
    [InlineData("p-{tenant}a", "p-{tenant}b")]
    [InlineData("p-{tenant}a", "p-z{tenant}")]
    [InlineData("p-{tenant}z", "p-a{tenant}")]
    [InlineData("p-{tenant}", "p-00112233445566778899aabbccddeeff")]
    public void Should_Accept_Keys_When_Templates_Do_Not_Overlap(string first, string second)
    {
        Assert.Empty(VaultTransitOptionsValidator.Validate(CreateWithKeys(first, second)));
        Assert.Empty(VaultTransitOptionsValidator.Validate(CreateWithKeys(second, first)));
    }

    [Fact]
    public void Should_Report_Only_Duplicate_When_Templates_Are_Identical()
    {
        var error = Assert.Single(VaultTransitOptionsValidator.Validate(CreateWithKeys("p-{tenant}", "p-{tenant}")));

        Assert.StartsWith("LKS5413", error, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Bind_All_Options_When_Configuration_Is_Used()
    {
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Address"] = "https://vault.example.invalid:8200",
            ["TokenFile"] = "/run/secrets/token",
            ["OperationTimeout"] = "00:00:03",
            ["EnableRewrap"] = "true",
            ["Keys:0:KeyId"] = "key",
            ["Keys:0:TransitKeyName"] = "Key.v1",
            ["Keys:0:ContextBinding"] = "false",
        }).Build();
        using var services = new ServiceCollection().AddKeyshiftVaultTransit("vault", configuration).BuildServiceProvider();

        var provider = services.GetRequiredService<IKeyWrappingProvider>();

        Assert.Equal(
            ("vault", ProviderCapabilities.Rewrap | ProviderCapabilities.Batch | ProviderCapabilities.SearchIndex),
            (provider.ProviderId, provider.Capabilities));
    }

    [Theory]
    [InlineData("CaCertificate")]
    [InlineData("Keys:0:Binding")]
    [InlineData("Keys")]
    [InlineData("Keys:1")]
    [InlineData("Keys:0:ContextBinding")]
    [InlineData("OperationTimeout")]
    [InlineData("CertificateRevocationMode")]
    public void Should_Throw_On_Resolution_When_Setting_Is_Unclear(string name)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { ["Keys:0:KeyId"] = "key", [name] = "marker" }).Build();
        using var services = new ServiceCollection().AddKeyshiftVaultTransit("vault", configuration).BuildServiceProvider();

        var error = Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<IKeyWrappingProvider>());

        Assert.StartsWith($"LKS5422: {name} ", Assert.Single(error.Failures), StringComparison.Ordinal);
        Assert.DoesNotContain("marker", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("Address", "https://user:marker@host:99999", "LKS5422: Address ")]
    [InlineData("Address", "http://[marker", "LKS5422: Address ")]
    [InlineData("Address", "", "LKS5401")]
    [InlineData("Mount", null, "LKS5403")]
    public void Should_Name_Setting_Without_Its_Value_When_Text_Is_Wrong(string name, string? value, string expected)
    {
        var configuration = new ConfigurationBuilder()
            .AddInMemoryCollection(new Dictionary<string, string?> { [name] = value }).Build();
        using var services = new ServiceCollection().AddKeyshiftVaultTransit("vault", configuration).BuildServiceProvider();

        var error = Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<IKeyWrappingProvider>());

        Assert.Contains(error.Failures, x => x.StartsWith(expected, StringComparison.Ordinal));
        Assert.DoesNotContain("marker", error.ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Describe_Every_Option_When_Schema_Is_Checked()
    {
        var schema = VaultTransitOptionsValidator.Schema.Members!;

        Assert.Equal(typeof(VaultTransitOptions).GetProperties().Select(static x => x.Name).Order(), schema.Keys.Order());
        Assert.Equal(
            typeof(VaultTransitKeyOptions).GetProperties().Select(static x => x.Name).Order(), schema["Keys"].Item!.Members!.Keys.Order());
    }

    [Fact]
    public void Should_Throw_On_Resolution_When_Options_Are_Invalid()
    {
        using var services = new ServiceCollection().AddKeyshiftVaultTransit("vault", static _ => { }).BuildServiceProvider();

        Assert.Throws<OptionsValidationException>(() => services.GetRequiredService<IKeyWrappingProvider>());
    }

    private static VaultTransitOptions CreateWithKeys(params string[] keyIds)
    {
        var options = CreateValid();
        options.Keys.Clear();
        foreach (var keyId in keyIds)
        {
            options.Keys.Add(new VaultTransitKeyOptions { KeyId = keyId, TransitKeyName = keyId });
        }

        return options;
    }

    private static VaultTransitOptions CreateValid() => new()
    {
        Address = new Uri("https://vault.example.invalid:8200"),
        TokenFile = "/run/secrets/token",
        Keys = { new VaultTransitKeyOptions { KeyId = "key", TransitKeyName = "Key_1.v2" } },
    };
}
