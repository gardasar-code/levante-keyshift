using Levante.Keyshift.Policies;
using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Unit.Core.Policies;

public sealed class PolicySnapshotTests
{
    private static readonly IKeyWrappingProvider[] Providers =
    [
        new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key).AddKey($"profile-{TestKeyshift.Tenant:N}"),
        new KeyWrapPaddedProvider("kms-b"),
    ];

    public static TheoryData<string, Action<KeyshiftOptions>> InvalidOptions => new()
    {
        { "LKS5203", static x => x.Providers["unknown"] = new ProviderModeOptions() },
        { "LKS5204", static x => x.Providers["kms-a"] = new ProviderModeOptions { Mode = (ProviderMode)7 } },
        { "LKS5205", static x => x.Policies.Clear() },
        { "LKS5206", static x => x.Providers["kms-a"] = new ProviderModeOptions { Mode = ProviderMode.ReadOnly } },
        { "LKS5207", static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-b")) },
        { "LKS5208", static x => x.Policies[0].Purpose = "" },
        { "LKS5208", static x => x.Policies[0].Purpose = "\uD800" },
        { "LKS5209", static x => x.Policies[0].MaxPlaintextSize = -1 },
        { "LKS5214", static x => x.Policies[0].Write!.ProviderId = null! },
        { "LKS5215", static x => x.Policies[0].Write!.KeyId = null! },
        { "LKS5209", static x => x.Policies[0].MaxPlaintextSize = EnvelopeFormat.MaxPlaintextSize + 1 },
        { "LKS5210", static x => x.Policies[0].Tenants.Mode = (TenantMode)7 },
        { "LKS5211", static x => x.Policies[0].Tenants.Mode = TenantMode.List },
        { "LKS5211", static x => x.Policies[0].Tenants.Allowed.Add(TestKeyshift.Tenant) },
        { "LKS5212", static x => x.Policies[0].Tenants.Mode = TenantMode.KeyTemplate },
        { "LKS5212", static x => x.Policies[0].Write!.KeyId = "p-{tenant}" },
        { "LKS5213", static x => x.Policies[0].Write = null },
        { "LKS5214", static x => x.Policies[0].Write!.ProviderId = "unknown" },
        { "LKS5214", static x => x.Policies[0].Read.Add(new RouteOptions { KeyId = "k" }) },
        { "LKS5215", static x => x.Policies[0].Write!.KeyId = "a/b" },

        // Half of the tenants would get a name that starts with a letter and works, the rest would lose their data.
        {
            "LKS5215",
            static x =>
            {
                x.Policies[0].Tenants.Mode = TenantMode.KeyTemplate;
                x.Policies[0].Write!.KeyId = "{tenant}-key";
            }
        },
        { "LKS5216", static x => x.Policies[0].Write!.AlgorithmId = 3 },
    };

    [Theory]
    [MemberData(nameof(InvalidOptions), DisableDiscoveryEnumeration = true)]
    public void Should_Report_Error_When_Options_Are_Invalid(string code, Action<KeyshiftOptions> change)
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        change(options);

        var snapshot = PolicySnapshot.TryCreate(options, Providers, out var errors);

        Assert.Null(snapshot);
        Assert.Contains(errors, x => x.StartsWith(code, StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Report_Error_When_Provider_Names_Are_Invalid_Or_Duplicated()
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        IKeyWrappingProvider[] providers = [.. Providers, new KeyWrapPaddedProvider("kms-a"), new KeyWrapPaddedProvider("Bad/Name")];

        Assert.Null(PolicySnapshot.TryCreate(options, providers, out var errors));

        Assert.Contains(errors, static x => x.StartsWith("LKS5201", StringComparison.Ordinal));
        Assert.Contains(errors, static x => x.StartsWith("LKS5202", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Allow_Only_Listed_Tenants_When_Mode_Is_List()
    {
        var snapshot = Create(static policy =>
        {
            policy.Tenants.Mode = TenantMode.List;
            policy.Tenants.Allowed.Add(TestKeyshift.Tenant);
        });

        Assert.Equal(TestKeyshift.Key, snapshot.ResolveWrite(TestKeyshift.Context).KeyId);
        Assert.Throws<KeyshiftPolicyException>(
            () => snapshot.ResolveWrite(EncryptionContext.Create(Guid.NewGuid(), TestKeyshift.Purpose, "r")));
    }

    [Fact]
    public void Should_Use_Separate_Keys_When_Mode_Is_Key_Template()
    {
        var snapshot = Create(static policy =>
        {
            policy.Tenants.Mode = TenantMode.KeyTemplate;
            policy.Write!.KeyId = "profile-{tenant}";
        });
        var other = EncryptionContext.Create(Guid.NewGuid(), TestKeyshift.Purpose, "r");

        Assert.Equal("profile-00112233445566778899aabbccddeeff", snapshot.ResolveWrite(TestKeyshift.Context).KeyId);
        Assert.NotEqual(snapshot.ResolveWrite(TestKeyshift.Context).KeyId, snapshot.ResolveWrite(other).KeyId);
    }

    [Fact]
    public void Should_Name_Route_In_Error_When_It_Is_Invalid()
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        options.Policies.Add(new PolicyOptions { Purpose = "other", Write = new RouteOptions { ProviderId = "kms-a", KeyId = "a/b" } });
        options.Policies[1].Read.Add(new RouteOptions { ProviderId = "kms-a", KeyId = "a/b" });

        Assert.Null(PolicySnapshot.TryCreate(options, Providers, out var errors));

        Assert.Contains(errors, static x => x.StartsWith("LKS5215: Policies[1].Write.KeyId", StringComparison.Ordinal));
        Assert.Contains(errors, static x => x.StartsWith("LKS5215: Policies[1].Read[0].KeyId", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Allow_Only_Empty_Data_When_Size_Limit_Is_Zero()
    {
        var snapshot = Create(static policy => policy.MaxPlaintextSize = 0);

        Assert.Equal(TestKeyshift.Key, snapshot.ResolveWrite(TestKeyshift.Context, 0).KeyId);
        var error = Assert.Throws<KeyshiftPolicyException>(() => snapshot.ResolveWrite(TestKeyshift.Context, 1));
        Assert.Contains("data size exceeds", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Explain_Refusal_When_Context_Is_Unknown_Or_Not_Created()
    {
        var snapshot = Create(static _ => { });
        var unknown = EncryptionContext.Create(TestKeyshift.Tenant, "unknown", "r");

        var refused = Assert.Throws<KeyshiftPolicyException>(() => snapshot.ResolveWrite(unknown));
        var invalid = Assert.Throws<ArgumentException>(() => snapshot.ResolveWrite(default));

        Assert.Contains("the context is not allowed", refused.Message, StringComparison.Ordinal);
        Assert.Contains("LKS5004", invalid.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Reuse_Route_When_Key_Does_Not_Depend_On_Tenant()
    {
        var snapshot = Create(static _ => { });

        Assert.Same(snapshot.ResolveWrite(TestKeyshift.Context), snapshot.ResolveWrite(TestKeyshift.Context));
    }

    [Fact]
    public void Should_Hide_Key_Name_When_Route_Is_Converted_To_String()
    {
        var route = Create(static _ => { }).ResolveWrite(TestKeyshift.Context);

        Assert.DoesNotContain(TestKeyshift.Key, route.ToString(), StringComparison.Ordinal);
        Assert.DoesNotContain("key", new WrapContext("key").ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Name_Route_But_Not_Key_When_Provider_Does_Not_Have_The_Key()
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        options.Policies[0].Write!.KeyId = "marker-write";
        options.Policies[0].Read.Add(new RouteOptions { ProviderId = "kms-a", KeyId = "marker-read" });

        Assert.Null(PolicySnapshot.TryCreate(options, [new InMemoryKeyWrappingProvider("kms-a").AddKey("other")], out var errors));

        Assert.Equal(2, errors.Count);
        Assert.StartsWith("LKS5219: Policies[0].Write.KeyId", errors[0], StringComparison.Ordinal);
        Assert.StartsWith("LKS5219: Policies[0].Read[0].KeyId", errors[1], StringComparison.Ordinal);
        Assert.DoesNotContain(errors, static x => x.Contains("marker", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Not_Ask_Provider_About_The_Key_When_Route_Is_Already_Invalid()
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        options.Policies[0].Write!.KeyId = "a/b";

        Assert.Null(PolicySnapshot.TryCreate(options, Providers, out var errors));

        Assert.StartsWith("LKS5215", Assert.Single(errors), StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Accept_Unknown_Key_When_Provider_Does_Not_Check_Routes()
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        options.Policies[0].Write!.KeyId = "unknown";

        Assert.NotNull(PolicySnapshot.TryCreate(options, [new KeyWrapPaddedProvider("kms-a")], out _));
    }

    private static PolicySnapshot Create(Action<PolicyOptions> change)
    {
        var options = new KeyshiftOptions();
        TestKeyshift.WriteToA(options);
        change(options.Policies[0]);
        return PolicySnapshot.TryCreate(options, Providers, out _)!;
    }
}
