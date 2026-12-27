using System.Security.Cryptography;
using System.Text.Json;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.AspNetCore.Http;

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
