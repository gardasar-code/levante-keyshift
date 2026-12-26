using System.Text;
using System.Text.Json;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.AspNetCore.Http;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed class TransitBatchTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Report_Only_Bad_Items_When_Batch_Partly_Fails()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var batch = await Batch.WrapAsync(fixture, 5);
        batch.Items[1] = batch.Items[1] with { WrappedKey = "vault:v1:AAAA\"},{\"x\":\""u8.ToArray() };
        batch.Items[2] = batch.Items[2] with { WrappedKey = "not transit"u8.ToArray() };
        batch.Items[3] = batch.Items[3] with { Binding = batch.Items[4].Binding };

        var errors = await batch.UnwrapAsync();

        Assert.Equal([null, 3004, 3004, 3004, null], errors.Select(static x => (int?)x.Error?.Code));
        batch.AssertUnwrapped(0, 4);
        Assert.Equal(["/v1/transit/encrypt/profile_key.v1", "/v1/transit/decrypt/profile_key.v1"], fixture.Server.Requests.Select(static x => x.Path));
    }

    [Fact]
    public async Task Should_Not_Call_Server_When_No_Item_Can_Be_Sent()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var destination = SecretKey.CreateEmpty();
        var provider = (IBatchKeyWrappingProvider)fixture.Provider;

        var errors = await provider.UnwrapBatchAsync(
            TransitFixture.KeyId, [new UnwrapBatchItem(new byte[1], destination, TransitFixture.Context().Binding)], Ct);

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, Assert.Single(errors).Error?.Code);
        Assert.Empty(await provider.UnwrapBatchAsync(TransitFixture.KeyId, [], Ct));
        Assert.Empty(await provider.WrapBatchAsync(TransitFixture.KeyId, [], Ct));
        Assert.Empty(fixture.Server.Requests);
    }

    [Theory]
    [InlineData("""{"batch_results":[{0},{1}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{2},{3}]}""")]
    [InlineData("""{"batch_results":[{0},{2},{1}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{1}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{"plaintext":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{"reference":"2"}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{"reference":"2","plaintext":null}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{"reference":2,"plaintext":""}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{"reference":"2","reference":"2","plaintext":""}]}""")]
    [InlineData("""{"batch_results":[{0},{1},{"reference":"2","plaintext":"","plaintext":""}]}""")]
    [InlineData("""{"batch_results":[{0},{1},null]}""")]
    [InlineData("""{"batch_results":[{0},{1},{2}""")]
    [InlineData("""{"batch_results":null}""")]
    [InlineData("""{"plaintext":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}""")]
    public async Task Should_Fail_Whole_Batch_Without_Writing_Keys_When_Results_Do_Not_Match_Items(string data)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var batch = await Batch.WrapAsync(fixture, 3);
        for (var i = 0; i < 4; i++)
        {
            data = data.Replace(
                $"{{{i}}}",
                $$"""{"plaintext":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","reference":"{{i}}"}""",
                StringComparison.Ordinal);
        }

        fixture.Server.Override = context => RespondAsync(context, 200, $$"""{"data":{{data}} }""");

        var error = await Assert.ThrowsAsync<KeyProviderException>(batch.UnwrapAsync);

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
        batch.AssertUnwrapped();
    }

    [Fact]
    public async Task Should_Not_Trust_Value_Of_Item_With_Error()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var batch = await Batch.WrapAsync(fixture, 3);
        const string value = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";
        fixture.Server.Override = context => RespondAsync(context, 200, $$"""
            {"data":{"batch_results":[
              {"reference":"0","plaintext":"{{value}}","error":"marker"},
              {"reference":"1","plaintext":"AAEC"},
              {"error":{"a":[1]},"reference":"2"}]} }
            """);

        var errors = await batch.UnwrapAsync();

        Assert.All(errors, static x => Assert.Equal(KeyshiftErrorCode.ProviderRejected, x.Error?.Code));
        Assert.All(errors, static x => Assert.DoesNotContain("marker", x.Error!.ToString(), StringComparison.Ordinal));
        batch.AssertUnwrapped();
    }

    [Fact]
    public async Task Should_Report_Item_When_Server_Did_Not_Wrap_It()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => RespondAsync(context, 400, """
            {"data":{"batch_results":[
              {"reference":"0","ciphertext":"vault:v1:AAAA"},
              {"reference":"1","error":"marker"},
              {"reference":"2","ciphertext":"AAAA"}]}}
            """);

        using var batch = Batch.Create(fixture, 3);
        var results = await batch.WrapAsync();

        Assert.Equal("vault:v1:AAAA", Encoding.ASCII.GetString(results[0].WrappedKey.Span));
        Assert.Equal([null, 3004, 3004], results.Select(static x => (int?)x.Error?.Code));
        Assert.All(results.Skip(1), static x => Assert.True(x.WrappedKey.IsEmpty));
    }

    [Theory]
    [InlineData(400, 3004, 1)]
    [InlineData(403, 3001, 1)]
    [InlineData(500, 3002, 1)]
    [InlineData(503, 3002, 3)]
    public async Task Should_Fail_Whole_Batch_When_Server_Refuses_It(int status, int code, int requests)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => RespondAsync(context, status, """{"errors":["marker"]}""");
        using var batch = Batch.Create(fixture, 2);

        var error = await Assert.ThrowsAsync<KeyProviderException>(batch.WrapAsync);

        Assert.Equal(code, (int)error.Code);
        Assert.Equal(requests, fixture.Server.Requests.Count);
    }

    [Fact]
    public async Task Should_Accept_Largest_Batch_And_Limit_Response_Size()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var batch = await Batch.WrapAsync(fixture, 128);

        Assert.All(await batch.UnwrapAsync(), static x => Assert.Null(x.Error));
        batch.AssertUnwrapped([.. Enumerable.Range(0, 128)]);

        // A key wrapped with RSA-4096.
        var large = "vault:v1:" + new string('A', 684);
        var results = string.Join(',', Enumerable.Range(0, 128).Select(i => $$"""{"ciphertext":"{{large}}","reference":"{{i}}"}"""));
        fixture.Server.Override = context => RespondAsync(context, 200, $$"""{"data":{"batch_results":[{{results}}]} }""");
        Assert.All(await batch.WrapAsync(), x => Assert.Equal(large, Encoding.ASCII.GetString(x.WrappedKey.Span)));

        fixture.Server.Override = context => RespondAsync(context, 200, new string(' ', 140_000));
        var error = await Assert.ThrowsAsync<KeyProviderException>(batch.WrapAsync);
        Assert.Contains("too large", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Wrapped keys are opaque bytes of a record, so they must not change the structure of the request.</summary>
    [Fact]
    public async Task Should_Escape_Longest_Wrapped_Keys()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var batch = await Batch.WrapAsync(fixture, 128);
        var longest = Encoding.ASCII.GetBytes("vault:v1:" + new string('"', 16384 - 9));
        for (var i = 0; i < batch.Items.Length; i++)
        {
            batch.Items[i] = batch.Items[i] with { WrappedKey = longest };
        }

        var received = new List<int>();
        fixture.Server.Override = async context =>
        {
            var body = await JsonSerializer.DeserializeAsync<JsonElement>(context.Request.Body);
            received.AddRange(body.GetProperty("batch_input").EnumerateArray().Select(static x => x.GetProperty("ciphertext").GetString()!.Length));
            return await RespondAsync(context, 403, "{}");
        };

        await Assert.ThrowsAsync<KeyProviderException>(batch.UnwrapAsync);

        Assert.Equal(Enumerable.Repeat(16384, 128), received);
    }

    private static async Task<bool> RespondAsync(HttpContext context, int status, string body)
    {
        context.Response.StatusCode = status;
        await context.Response.WriteAsync(body);
        return true;
    }

    /// <summary>Data keys, each with its own binding, and the keys unwrapped from them.</summary>
    private sealed class Batch : IDisposable
    {
        private readonly IBatchKeyWrappingProvider _provider;
        private readonly SecretKey[] _keys;

        private Batch(IBatchKeyWrappingProvider provider, int count)
        {
            _provider = provider;
            _keys = [.. Enumerable.Range(0, count).Select(static _ => SecretKey.Generate())];
            Items = [.. Enumerable.Range(0, count).Select(static i =>
                new UnwrapBatchItem(default, SecretKey.CreateEmpty(), TransitFixture.Context((byte)i).Binding))];
        }

        public UnwrapBatchItem[] Items { get; }

        public static Batch Create(TransitFixture fixture, int count) => new((IBatchKeyWrappingProvider)fixture.Provider, count);

        public static async Task<Batch> WrapAsync(TransitFixture fixture, int count)
        {
            var batch = Create(fixture, count);
            var results = await batch.WrapAsync();
            for (var i = 0; i < count; i++)
            {
                Assert.Null(results[i].Error);
                batch.Items[i] = batch.Items[i] with { WrappedKey = results[i].WrappedKey };
            }

            return batch;
        }

        public Task<IReadOnlyList<WrapBatchResult>> WrapAsync() => _provider.WrapBatchAsync(
            TransitFixture.KeyId, [.. _keys.Select((x, i) => new WrapBatchItem(x, Items[i].Binding))], Ct);

        public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapAsync() => _provider.UnwrapBatchAsync(TransitFixture.KeyId, Items, Ct);

        /// <summary>Exactly these keys are written, and each is equal to the original one.</summary>
        public void AssertUnwrapped(params int[] indexes)
        {
            Assert.Equal(indexes, Enumerable.Range(0, Items.Length).Where(i => Items[i].Destination.HasValue));
            Assert.All(indexes, i => Assert.True(_keys[i].DangerousGetBuffer().SequenceEqual(Items[i].Destination.DangerousGetBuffer())));
        }

        public void Dispose()
        {
            foreach (var key in _keys.Concat(Items.Select(static x => x.Destination)))
            {
                key.Dispose();
            }
        }
    }
}
