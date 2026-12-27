using System.Security.Cryptography;
using System.Text.Json;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed class TransitSearchIndexTests
{
    private const string Index = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

    private static readonly ReadOnlyMemory<byte>[] Digests = [SHA256.HashData([1]), SHA256.HashData([2])];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The server ignores a version inside an item, so it must be next to the items.</summary>
    [Fact]
    public async Task Should_Fix_Algorithm_And_First_Version_When_Request_Is_Sent()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        JsonElement body = default;
        fixture.Server.Override = async context =>
        {
            body = await JsonSerializer.DeserializeAsync<JsonElement>(context.Request.Body);
            return await RespondAsync(context, 200, Results($"vault:v1:{Index}", $"vault:v1:{Index}"));
        };

        await ComputeAsync(fixture);

        Assert.Equal("/v1/transit/hmac/profile_key.v1", Assert.Single(fixture.Server.Requests).Path);
        Assert.Equal(["algorithm", "batch_input", "key_version"], body.EnumerateObject().Select(static x => x.Name).Order());
        Assert.Equal(("sha2-256", 1), (body.GetProperty("algorithm").GetString(), body.GetProperty("key_version").GetInt32()));
        Assert.Equal(
            Digests.Select(static x => Convert.ToBase64String(x.Span)),
            body.GetProperty("batch_input").EnumerateArray().Select(static x => x.GetProperty("input").GetString()));
    }

    [Fact]
    public async Task Should_Keep_Indexes_When_Key_Is_Rotated()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        var before = await ComputeAsync(fixture);
        fixture.Server.RotateKey(TransitFixture.KeyName);

        var after = await ComputeAsync(fixture);

        Assert.Equal(before.Select(static x => x.Index.ToArray()), after.Select(static x => x.Index.ToArray()));
        Assert.All(after, static x => Assert.Null(x.Error));
    }

    [Theory]
    [InlineData("vault:v2:" + Index)]
    [InlineData("vault:v10:" + Index)]
    [InlineData("vault:v1:")]
    [InlineData("vault:v1:AAEC")]
    [InlineData("vault:v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHg==")]
    [InlineData("vault:v1:" + Index + " ")]
    [InlineData("vault:v1:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g")]
    [InlineData("vault:v1:****************************************8=")]
    [InlineData("vault:v1:" + Index + "AAAA")]
    [InlineData(Index)]
    [InlineData("")]
    public async Task Should_Refuse_Only_This_Item_When_Its_Index_Is_Not_Of_First_Version_Or_Not_32_Bytes(string value)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => RespondAsync(context, 200, Results(value, $"vault:v1:{Index}"));

        var results = await ComputeAsync(fixture);

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, results[0].Error?.Code);
        Assert.True(results[0].Index.IsEmpty);
        Assert.Null(results[1].Error);
        Assert.Equal(Convert.FromBase64String(Index), results[1].Index.ToArray());
    }

    [Fact]
    public async Task Should_Not_Trust_Index_When_Item_Has_Error()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => RespondAsync(context, 200, $$"""
            {"data":{"batch_results":[
              {"reference":"0","hmac":"vault:v1:{{Index}}","error":"marker"},
              {"reference":"1","hmac":"vault:v1:{{Index}}","valid":false}]} }
            """);

        var results = await ComputeAsync(fixture);

        Assert.Equal([3004, null], results.Select(static x => (int?)x.Error?.Code));
        Assert.True(results[0].Index.IsEmpty);
        Assert.DoesNotContain("marker", results[0].Error!.ToString(), StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("""{"batch_results":[{"reference":"0","hmac":"x"}]}""")]
    [InlineData("""{"batch_results":[{"reference":"1","hmac":"x"},{"reference":"0","hmac":"x"}]}""")]
    [InlineData("""{"batch_results":[{"reference":"0","hmac":"x"},{"hmac":"x"}]}""")]
    [InlineData("""{"batch_results":[{"reference":"0","hmac":"x"},{"reference":"1"}]}""")]
    [InlineData("""{"hmac":"x"}""")]
    public async Task Should_Fail_Whole_Batch_When_Results_Do_Not_Match_Digests(string data)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => RespondAsync(
            context, 200, $$"""{"data":{{data.Replace("\"x\"", $"\"vault:v1:{Index}\"", StringComparison.Ordinal)}} }""");

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => ComputeAsync(fixture));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
    }

    [Theory]
    [InlineData(400, 3004, 1)]
    [InlineData(403, 3001, 1)]
    [InlineData(503, 3002, 3)]
    public async Task Should_Fail_When_Server_Refuses_Request(int status, int code, int requests)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => RespondAsync(context, status, """{"errors":["marker"]}""");

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => ComputeAsync(fixture));

        Assert.Equal(code, (int)error.Code);
        Assert.DoesNotContain("marker", error.ToString(), StringComparison.Ordinal);
        Assert.Equal(requests, fixture.Server.Requests.Count);
    }

    [Fact]
    public async Task Should_Accept_Largest_Batch_And_Skip_Empty_One()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        var indexer = (IIndexKeyProvider)fixture.Provider;
        ReadOnlyMemory<byte>[] digests = [.. Enumerable.Range(0, 128).Select(static x => SHA256.HashData([(byte)x]))];

        Assert.Empty(await indexer.ComputeIndexBatchAsync(TransitFixture.KeyId, [], Ct));
        Assert.Empty(fixture.Server.Requests);
        var results = await indexer.ComputeIndexBatchAsync(TransitFixture.KeyId, digests, Ct);

        Assert.Equal(128, results.Select(static x => Convert.ToHexString(x.Index.Span)).Distinct().Count());
        await Assert.ThrowsAsync<KeyProviderException>(() => indexer.ComputeIndexBatchAsync("missing", digests, Ct));
    }

    [Theory]
    [InlineData("profile-key", "profile_key.v1")]
    [InlineData("unknown", "")]
    [InlineData("p-00112233445566778899aabbccddeeff", "p_00112233445566778899aabbccddeeff")]
    [InlineData("p-{tenant}", "p_{tenant} one")]
    [InlineData("q-{tenant}", "")]
    [InlineData("p-ffeeddccbbaa99887766554433221100", "one")]
    public async Task Should_Return_Addresses_Without_Request_When_Asked_About_Key(string keyId, string names)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x =>
        {
            x.Keys.Add(new VaultTransitKeyOptions { KeyId = "p-{tenant}", TransitKeyName = "p_{tenant}" });
            x.Keys.Add(new VaultTransitKeyOptions { KeyId = "p-ffeeddccbbaa99887766554433221100", TransitKeyName = "one" });
        });

        var addresses = ((IIndexKeyProvider)fixture.Provider).GetKeyAddresses(keyId);

        Assert.Equal(
            names.Split(' ', StringSplitOptions.RemoveEmptyEntries).Order(),
            addresses.Select(x => x.Replace($"http://{fixture.Server.Address.IdnHost}:{fixture.Server.Address.Port}/transit/keys/", "", StringComparison.Ordinal)).Order());
        Assert.Empty(fixture.Server.Requests);
    }

    /// <summary>The index key is <c>common_key</c> in the provider <c>vault-a</c>, the data key is in <c>vault-b</c>.</summary>
    [Theory]
    [InlineData("https://kms.example", null, "transit", "common_key", true)]
    [InlineData("https://KMS.example:443/", null, "transit", "common_key", true)]
    [InlineData("https://kms.example.", null, "transit", "common_key", true)]
    [InlineData("https://kms.example", "root", "transit", "common_key", true)]
    [InlineData("https://kms.example", "root/", "transit", "common_key", true)]
    [InlineData("https://kms.example", null, "transit", "other", false)]
    [InlineData("https://kms.example:8200", null, "transit", "common_key", false)]
    [InlineData("https://other.example", null, "transit", "common_key", false)]
    [InlineData("https://kms.example", null, "transit-b", "common_key", false)]
    [InlineData("https://kms.example", "team", "transit", "common_key", false)]
    public void Should_Refuse_Index_When_Another_Provider_Uses_Same_Key(
        string address, string? serverNamespace, string mount, string keyName, bool isRefused) =>
        AssertRefusal(isRefused, ("https://kms.example", null, "transit"), (address, serverNamespace, mount), keyName);

    /// <summary>The server joins the namespace and the path, so these are ways to write one address.</summary>
    [Theory]
    [InlineData("team/", "transit", true)]
    [InlineData(null, "team/transit", true)]
    [InlineData(null, "transit", false)]
    public void Should_Compare_Whole_Path_When_Provider_Has_Namespace(string? serverNamespace, string mount, bool isRefused) =>
        AssertRefusal(
            isRefused, ("https://kms.example", "team", "transit"), ("https://kms.example", serverNamespace, mount), "common_key");

    [Fact]
    public void Should_Refuse_Index_When_Host_Is_Written_In_Unicode_And_Punycode() => AssertRefusal(
        isRefused: true, ("https://b\u00FCcher.example", null, "transit"), ("https://xn--bcher-kva.example", null, "transit"), "common_key");

    private static void AssertRefusal(
        bool isRefused,
        (string Address, string? Namespace, string Mount) index,
        (string Address, string? Namespace, string Mount) data,
        string dataKeyName)
    {
        var services = new ServiceCollection().AddKeyshift(static x =>
        {
            var policy = new PolicyOptions { Purpose = "profile", Write = new RouteOptions { ProviderId = "vault-b", KeyId = "data" } };
            policy.Tenants.Mode = TenantMode.Any;
            policy.Indexes.Add(new SearchIndexOptions { Name = "v1", ProviderId = "vault-a", KeyId = "index" });
            x.Policies.Add(policy);
        });
        Add("vault-a", index, "index", "common_key");
        Add("vault-b", data, "data", dataKeyName);
        using var provider = services.BuildServiceProvider();

        var error = Record.Exception(() => provider.GetRequiredService<ISearchIndexer>());

        Assert.Equal(isRefused, error is not null);
        if (error is not null)
        {
            Assert.Contains("LKS5224: Policies[0].Indexes[0]", error.Message, StringComparison.Ordinal);
            Assert.DoesNotContain("kms.example", error.Message, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("common_key", error.Message, StringComparison.Ordinal);
        }

        void Add(string providerId, (string Address, string? Namespace, string Mount) server, string keyId, string keyName) =>
            services.AddKeyshiftVaultTransit(providerId, x =>
            {
                (x.Address, x.Namespace, x.Mount, x.TokenFile) = (new Uri(server.Address), server.Namespace, server.Mount, "token");
                x.Keys.Add(new VaultTransitKeyOptions { KeyId = keyId, TransitKeyName = keyName });
            });
    }

    private static Task<IReadOnlyList<IndexKeyResult>> ComputeAsync(TransitFixture fixture) =>
        ((IIndexKeyProvider)fixture.Provider).ComputeIndexBatchAsync(TransitFixture.KeyId, Digests, Ct);

    private static string Results(params string[] values) => JsonSerializer.Serialize(
        new { data = new { batch_results = values.Select(static (x, i) => new { hmac = x, valid = false, reference = $"{i}" }) } });

    private static async Task<bool> RespondAsync(HttpContext context, int status, string body)
    {
        context.Response.StatusCode = status;
        await context.Response.WriteAsync(body);
        return true;
    }
}
