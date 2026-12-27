using Levante.Keyshift.Policies;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core.Policies;

public sealed class SearchIndexPolicyTests
{
    private const string TenantName = "00112233445566778899aabbccddeeff";

    public static TheoryData<string, Action<KeyshiftOptions>> InvalidOptions => new()
    {
        { "LKS5213: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0] = null! },
        { "LKS5214: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].ProviderId = "unknown" },
        { "LKS5214: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].ProviderId = null! },
        { "LKS5215: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].KeyId = "a/b" },
        { "LKS5215: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].KeyId = null! },
        { "LKS5219: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].KeyId = "missing" },
        { "LKS5220: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].Name = "" },
        { "LKS5220: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].Name = null! },
        { "LKS5220: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].Name = "V1" },
        { "LKS5220: Policies[0].Indexes[1]", static x => x.Policies[0].Indexes.Add(CreateIndex("v1", "second-index")) },
        { "LKS5221: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].ProviderId = "kms-b" },
        { "LKS5221: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].ProviderId = "kms-undeclared" },
        { "LKS5221: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].ProviderId = "kms-unimplemented" },
        {
            "LKS5222: Policies[0].Indexes[0]",
            static x =>
            {
                x.Policies[0].Tenants.Mode = TenantMode.KeyTemplate;
                x.Policies[0].Write!.KeyId = "profile-{tenant}";
            }
        },
        { "LKS5223: Policies[0].Indexes[0]", static x => x.Policies[0].Indexes[0].KeyId = TestKeyshift.Key },
        { "LKS5223: Policies[0].Indexes[1]", static x => x.Policies[0].Indexes.Add(CreateIndex("v2", "index")) },

        // A key of another policy, also one that is only read.
        { "LKS5223: Policies[0].Indexes[0]", static x => x.Policies.Add(CreatePolicy("index")) },
        {
            "LKS5223: Policies[0].Indexes[0]",
            static x =>
            {
                var policy = CreatePolicy("second-index");
                policy.Read.Add(new RouteOptions { ProviderId = "kms-a", KeyId = "index" });
                x.Policies.Add(policy);
            }
        },
        {
            "LKS5223: Policies[1].Indexes[0]",
            static x =>
            {
                var policy = CreatePolicy(TestKeyshift.Key);
                policy.Indexes.Add(CreateIndex("v1", "index"));
                x.Policies.Add(policy);
            }
        },

        // One tenant is enough for a name from a template to meet an exact name or another template.
        { "LKS5223: Policies[1].Indexes[0]", static x => x.Policies.Add(CreateTemplatePolicy("data-{tenant}", $"data-{TenantName}")) },
        { "LKS5223: Policies[1].Indexes[0]", static x => x.Policies.Add(CreateTemplatePolicy("data-{tenant}", "data-{tenant}")) },
        { "LKS5223: Policies[1].Indexes[0]", static x => x.Policies.Add(CreateTemplatePolicy("data-a{tenant}", "data-{tenant}a")) },
        {
            "LKS5223: Policies[1].Indexes[0]",
            static x =>
            {
                x.Policies[0].Write!.KeyId = $"data-{TenantName}";
                x.Policies.Add(CreateTemplatePolicy("search-{tenant}", "data-{tenant}"));
            }
        },
    };

    [Theory]
    [MemberData(nameof(InvalidOptions), DisableDiscoveryEnumeration = true)]
    public void Should_Report_Error_When_Index_Is_Invalid(string expected, Action<KeyshiftOptions> change)
    {
        var options = CreateOptions();
        change(options);

        Assert.Null(PolicySnapshot.TryCreate(options, CreateProviders(), out var errors));

        Assert.Contains(errors, x => x.StartsWith(expected, StringComparison.Ordinal));
        Assert.DoesNotContain(errors, static x => x.Contains("second-index", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Accept_Indexes_When_Their_Keys_Are_Separate()
    {
        var options = CreateOptions();
        options.Policies[0].Indexes.Add(CreateIndex("v2", "second-index"));
        options.Policies.Add(CreateTemplatePolicy("data-{tenant}", "search-{tenant}"));
        // The same name in another KMS is another key.
        options.Policies[0].Read.Add(new RouteOptions { ProviderId = "kms-b", KeyId = "index" });

        var snapshot = PolicySnapshot.TryCreate(options, CreateProviders(), out var errors);

        Assert.Empty(errors);
        Assert.Equal("second-index", snapshot!.ResolveIndex(Context(TestKeyshift.Purpose, "v2"), 0).KeyId);
        Assert.Equal($"search-{TenantName}", snapshot.ResolveIndex(Context("other", "v1"), 0).KeyId);
    }

    /// <summary>The names of the keys differ here, and only the addresses show that the key is the same.</summary>
    [Theory]
    [InlineData("kms/key", "kms/key", "kms/other", "LKS5224: Policies[0].Indexes[0]")]
    [InlineData("kms/other", "kms/key", "kms/key", "LKS5224: Policies[0].Indexes[0]", "LKS5224: Policies[0].Indexes[1]")]
    [InlineData("kms/key-{tenant}", "kms/key-" + TenantName, "kms/other", "LKS5224: Policies[0].Indexes[0]")]
    [InlineData("kms/other kms/key", "kms/more kms/key", "", "LKS5224: Policies[0].Indexes[0]")]
    [InlineData("kms/key-{tenant}ab", "kms/key-ab{tenant}", "kms/other", "LKS5224: Policies[0].Indexes[0]")]
    [InlineData("kms/key-{tenant}xy", "kms/key-ab{tenant}", "kms/other")]
    [InlineData("kms/key-{tenant}ab", "kms/key-xy{tenant}", "kms/other")]
    [InlineData("kms/{tenant}-" + TenantName, "kms/" + TenantName + "-{tenant}", "kms/other", "LKS5224: Policies[0].Indexes[0]")]
    [InlineData("kms/{tenant}-" + TenantName, "kms/" + TenantName + "_{tenant}", "kms/other")]
    [InlineData("kms/{tenant}/x/" + TenantName, "kms/" + TenantName + "/y/{tenant}", "kms/other")]
    [InlineData("kms/key-{tenant}", "kms/key-zz112233445566778899aabbccddeeff", "kms/other")]
    [InlineData("kms/key", "kms/key-" + TenantName, "kms/KEY")]
    [InlineData("", "", "")]
    public void Should_Refuse_Index_When_Its_Key_Has_Another_Name(string route, string index, string secondIndex, params string[] expected)
    {
        var addresses = new Dictionary<string, string> { [TestKeyshift.Key] = route, ["index"] = index, ["foreign"] = secondIndex };
        RecordingProvider CreateProvider(string providerId, params string[] keys)
        {
            var inner = new InMemoryKeyWrappingProvider(providerId);
            Array.ForEach(keys, x => inner.AddKey(x));
            return new(inner) { ChangeAddresses = x => addresses[x].Split(' ', StringSplitOptions.RemoveEmptyEntries) };
        }

        var options = CreateOptions();
        options.Policies[0].Indexes.Add(new SearchIndexOptions { Name = "v2", ProviderId = "kms-c", KeyId = "foreign" });

        PolicySnapshot.TryCreate(options, [CreateProvider("kms-a", TestKeyshift.Key, "index"), CreateProvider("kms-c", "foreign")], out var errors);

        Assert.Equal(expected, errors.Select(static x => x[..x.IndexOf(".KeyId", StringComparison.Ordinal)]));
        Assert.DoesNotContain(errors, static x => x.Contains("kms/", StringComparison.Ordinal));
    }

    /// <summary>An adapter written without nullable annotations may do this. Then only the logical names are compared.</summary>
    [Fact]
    public void Should_Compare_Only_Names_When_Provider_Returns_No_Addresses()
    {
        var provider = new RecordingProvider(new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key).AddKey("index"))
        {
            ChangeAddresses = static _ => null!,
        };

        Assert.NotNull(PolicySnapshot.TryCreate(CreateOptions(), [provider], out _));
    }

    /// <summary>Its addresses may be anything: it has not promised to report them.</summary>
    [Fact]
    public void Should_Not_Ask_For_Addresses_When_Provider_Does_Not_Declare_Search_Indexes()
    {
        var options = CreateOptions();
        options.Policies[0].Read.Add(new RouteOptions { ProviderId = "kms-b", KeyId = "old" });
        var other = new RecordingProvider(new InMemoryKeyWrappingProvider("kms-b").AddKey("old"))
        {
            Capabilities = ProviderCapabilities.None,
            ChangeAddresses = static _ => throw new InvalidOperationException(),
        };

        var provider = new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key).AddKey("index");

        Assert.NotNull(PolicySnapshot.TryCreate(options, [provider, other], out _));
    }

    /// <summary>Without an index there is nothing to compare, and two names of one data key are allowed.</summary>
    [Fact]
    public void Should_Not_Ask_For_Addresses_When_Policy_Has_No_Indexes()
    {
        var options = CreateOptions();
        options.Policies[0].Indexes.Clear();
        options.Policies[0].Read.Add(new RouteOptions { ProviderId = "kms-a", KeyId = "index" });
        var provider = new RecordingProvider(new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key).AddKey("index"))
        {
            ChangeAddresses = static _ => throw new InvalidOperationException(),
        };

        Assert.NotNull(PolicySnapshot.TryCreate(options, [provider], out _));
    }

    /// <summary>An index does not write data, so a provider that must not get new records can still calculate it.</summary>
    [Fact]
    public void Should_Accept_Index_When_Provider_Is_Read_Only()
    {
        var options = CreateOptions();
        options.Policies[0].Write!.ProviderId = "kms-b";
        options.Providers["kms-a"] = new ProviderModeOptions { Mode = ProviderMode.ReadOnly };

        Assert.NotNull(PolicySnapshot.TryCreate(options, CreateProviders(), out _));
    }

    [Fact]
    public async Task Should_Read_Indexes_And_Refuse_Misspelled_Setting_When_Policy_Is_In_Configuration()
    {
        var settings = new Dictionary<string, string?>
        {
            ["Policies:0:Purpose"] = TestKeyshift.Purpose,
            ["Policies:0:Write:ProviderId"] = "kms-a",
            ["Policies:0:Write:KeyId"] = TestKeyshift.Key,
            ["Policies:0:Indexes:0:Name"] = "v1",
            ["Policies:0:Indexes:0:ProviderId"] = "kms-a",
            ["Policies:0:Indexes:0:KeyId"] = "index",
        };
        using var valid = Create(settings);
        var index = await valid.GetRequiredService<ISearchIndexer>().ComputeAsync(
            new byte[1], Context(TestKeyshift.Purpose, "v1"), TestContext.Current.CancellationToken);
        Assert.Equal(32, index.Length);

        settings["Policies:0:Indexes:0:KeyIdentifier"] = "marker";
        using var invalid = Create(settings);
        var error = Assert.ThrowsAny<Exception>(() => invalid.GetRequiredService<ISearchIndexer>());
        Assert.Contains("LKS5217: Policies:0:Indexes:0:KeyIdentifier", error.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("marker", error.ToString(), StringComparison.Ordinal);
    }

    private static ServiceProvider Create(Dictionary<string, string?> settings) => TestKeyshift.CreateServices(
        CreateProviders(), x => x.AddKeyshift(new ConfigurationBuilder().AddInMemoryCollection(settings).Build()));

    private static SearchIndexContext Context(string purpose, string name) =>
        SearchIndexContext.Create(TestKeyshift.Tenant, purpose, name);

    private static IKeyWrappingProvider[] CreateProviders()
    {
        var kms = new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key).AddKey("index").AddKey("second-index")
            .AddKey($"data-{TenantName}").AddKey($"data-a{TenantName}").AddKey($"data-{TenantName}a").AddKey($"search-{TenantName}");
        return
        [
            kms,
            new KeyWrapPaddedProvider("kms-b").AddKey(TestKeyshift.Key).AddKey("index"),
            new RecordingProvider(new InMemoryKeyWrappingProvider("kms-undeclared").AddKey("index"))
            {
                Capabilities = ProviderCapabilities.Batch,
            },
            new DeclaredOnlyProvider("kms-unimplemented"),
        ];
    }

    private static KeyshiftOptions CreateOptions()
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        options.Policies[0].Indexes.Add(CreateIndex("v1", "index"));
        return options;
    }

    private static PolicyOptions CreatePolicy(string keyId) =>
        new() { Purpose = "other", Write = new RouteOptions { ProviderId = "kms-a", KeyId = keyId } };

    private static PolicyOptions CreateTemplatePolicy(string keyId, string indexKeyId)
    {
        var policy = CreatePolicy(keyId);
        policy.Tenants.Mode = TenantMode.KeyTemplate;
        policy.Indexes.Add(CreateIndex("v1", indexKeyId));
        return policy;
    }

    private static SearchIndexOptions CreateIndex(string name, string keyId) =>
        new() { Name = name, ProviderId = "kms-a", KeyId = keyId };

    /// <summary>A wrapper that passes the capabilities on but forgets the interface.</summary>
    private sealed class DeclaredOnlyProvider(string providerId) : IKeyWrappingProvider
    {
        public string ProviderId => providerId;

        public ProviderCapabilities Capabilities => ProviderCapabilities.SearchIndex;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }
}
