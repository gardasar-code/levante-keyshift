using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using NSubstitute;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class SearchIndexerTests
{
    private const string IndexKey = "email-index";
    private const string SecondIndexKey = "email-index-2";

    private static readonly byte[] Value = "user@example.invalid"u8.ToArray();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static SearchIndexContext Context { get; } = CreateContext();

    [Fact]
    public async Task Should_Reproduce_Vectors_When_Value_Is_Indexed()
    {
        using var document = JsonDocument.Parse(
            await File.ReadAllBytesAsync(Path.Combine(AppContext.BaseDirectory, "vectors", "vector.search-index.json"), Ct));
        var key = Hex(document.RootElement, "keyHex");
        JsonElement[] samples = [.. document.RootElement.GetProperty("samples").EnumerateArray()];
        Assert.Equal(4, samples.Length);
        foreach (var sample in samples)
        {
            var purpose = sample.GetProperty("purpose").GetString()!;
            var kms = new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key).AddKey(IndexKey, key);
            using var services = TestKeyshift.CreateServices([kms], x => x.AddKeyshift(options =>
            {
                Configure(options);
                options.Policies[0].Purpose = purpose;
            }));
            var context = SearchIndexContext.Create(sample.GetProperty("tenantId").GetGuid(), purpose, "v1");
            var value = Hex(sample, "valueHex");

            Assert.Equal(Hex(sample, "digestHex"), SearchIndexInput.ComputeDigest(context, value));
            Assert.Equal(Hex(sample, "indexHex"), await services.GetRequiredService<ISearchIndexer>().ComputeAsync(value, context, Ct));
        }
    }

    [Fact]
    public async Task Should_Separate_Tenants_Purposes_And_Index_Keys_When_Values_Are_Equal()
    {
        using var stand = new Stand(static x =>
        {
            x.Policies[0].Indexes.Add(new SearchIndexOptions { Name = "v2", ProviderId = "kms-a", KeyId = SecondIndexKey });
        });

        var indexes = new[]
        {
            await stand.Indexer.ComputeAsync(Value, Context, Ct),
            await stand.Indexer.ComputeAsync(Value, CreateContext(tenant: Guid.NewGuid()), Ct),
            await stand.Indexer.ComputeAsync(Value, CreateContext(name: "v2"), Ct),
            await stand.Indexer.ComputeAsync("User@example.invalid"u8.ToArray(), Context, Ct),
        };

        Assert.Equal(4, indexes.Select(Convert.ToHexString).Distinct().Count());
        Assert.Equal(indexes[0], await stand.Indexer.ComputeAsync(Value, Context, Ct));
        Assert.NotEqual(
            SearchIndexInput.ComputeDigest(Context, Value),
            SearchIndexInput.ComputeDigest(CreateContext(purpose: "profile.phone"), Value));

        // The text cannot move between the purpose and the value.
        Assert.NotEqual(
            SearchIndexInput.ComputeDigest(CreateContext(purpose: "ab"), "c"u8),
            SearchIndexInput.ComputeDigest(CreateContext(purpose: "a"), "bc"u8));
    }

    [Fact]
    public async Task Should_Use_Key_Of_Tenant_When_Mode_Is_Key_Template()
    {
        var other = Guid.NewGuid();
        using var stand = new Stand(
            static x =>
            {
                x.Policies[0].Tenants.Mode = TenantMode.KeyTemplate;
                x.Policies[0].Write!.KeyId = "profile-{tenant}";
                x.Policies[0].Indexes[0].KeyId = "index-{tenant}";
            },
            $"profile-{TestKeyshift.Tenant:N}",
            $"index-{TestKeyshift.Tenant:N}");

        Assert.Equal(32, (await stand.Indexer.ComputeAsync(Value, Context, Ct)).Length);

        // The KMS has no index key for this tenant.
        await Assert.ThrowsAsync<KeyProviderException>(() => stand.Indexer.ComputeAsync(Value, CreateContext(other), Ct));
    }

    [Fact]
    public async Task Should_Not_Call_Kms_When_Policy_Refuses_Value()
    {
        using var stand = new Stand(static x =>
        {
            x.Policies[0].MaxPlaintextSize = Value.Length;
            x.Policies[0].Tenants.Mode = TenantMode.List;
            x.Policies[0].Tenants.Allowed.Add(TestKeyshift.Tenant);
        });
        (byte[] Value, SearchIndexContext Context)[] refused =
        [
            (Value, CreateContext(name: "v2")),
            (Value, CreateContext(tenant: Guid.NewGuid())),
            (Value, CreateContext(purpose: "unknown")),
            ([.. Value, 1], Context),
        ];

        foreach (var (value, context) in refused)
        {
            var error = await Assert.ThrowsAsync<KeyshiftPolicyException>(() => stand.Indexer.ComputeAsync(value, context, Ct));
            Assert.Equal(KeyshiftErrorCode.PolicyViolation, error.Code);
        }

        var invalid = await Assert.ThrowsAsync<ArgumentException>(() => stand.Indexer.ComputeAsync(Value, default, Ct));
        Assert.Contains("LKS5008", invalid.Message, StringComparison.Ordinal);
        await Assert.ThrowsAsync<ArgumentException>(() => stand.Indexer.ComputeBatchAsync([new(Value, Context), default], Ct));
        Assert.Equal(0, stand.KmsA.Calls);
        await stand.Indexer.ComputeAsync(Value, Context, Ct);
    }

    [Fact]
    public async Task Should_Have_No_Indexes_When_Policy_Does_Not_Name_Them()
    {
        using var stand = new Stand(static x => x.Policies[0].Indexes.Clear());

        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => stand.Indexer.ComputeAsync(Value, Context, Ct));
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("extra")]
    [InlineData("short")]
    [InlineData("long")]
    [InlineData("error")]
    [InlineData("null")]
    public async Task Should_Fail_Without_Index_When_Provider_Answer_Is_Wrong(string answer)
    {
        using var stand = new Stand();
        stand.KmsA.ChangeIndexes = x => answer switch
        {
            "missing" => [],
            "extra" => [.. x, x[0]],
            "short" => [new IndexKeyResult(x[0].Index[..31])],
            "long" => [new IndexKeyResult(new byte[33])],
            "error" => [new IndexKeyResult(x[0].Index, new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "refused."))],
            _ => null!,
        };

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => stand.Indexer.ComputeAsync(Value, Context, Ct));
        var result = Assert.Single(await stand.Indexer.ComputeBatchAsync([new(Value, Context)], Ct));
        Assert.False(result.IsSuccess);
        Assert.Null(result.Index);
    }

    [Fact]
    public async Task Should_Keep_Order_And_Call_Kms_Once_For_Each_Key_When_Batch_Is_Mixed()
    {
        using var stand = new Stand(static x =>
        {
            x.Policies[0].Indexes.Add(new SearchIndexOptions { Name = "v2", ProviderId = "kms-a", KeyId = SecondIndexKey });
        });
        SearchIndexItem[] items =
        [
            new(new byte[] { 1 }, Context),
            new(new byte[] { 1 }, CreateContext(name: "v2")),
            new(new byte[] { 1 }, CreateContext(name: "unknown")),
            new(new byte[] { 2 }, Context),
            new(new byte[] { 2 }, CreateContext(name: "v2")),
        ];

        var results = await stand.Indexer.ComputeBatchAsync(items, Ct);

        Assert.Equal([2, 2], stand.KmsA.Batches);
        Assert.Equal([true, true, false, true, true], results.Select(static x => x.IsSuccess));
        Assert.Equal(KeyshiftErrorCode.PolicyViolation, results[2].Error!.Code);
        foreach (var i in (int[])[0, 1, 3, 4])
        {
            Assert.Equal(await stand.Indexer.ComputeAsync(items[i].Value, items[i].Context, Ct), results[i].Index!.Value.ToArray());
        }

        Assert.Empty(await stand.Indexer.ComputeBatchAsync([], Ct));
    }

    [Theory]
    [InlineData(true, 1)]
    [InlineData(false, 2)]
    public async Task Should_Stop_Calling_Kms_Only_When_Its_Failure_Is_Transient(bool isTransient, int calls)
    {
        using var stand = new Stand(static x =>
        {
            x.Policies[0].Indexes.Add(new SearchIndexOptions { Name = "v2", ProviderId = "kms-a", KeyId = SecondIndexKey });
        });
        stand.KmsA.Before = _ => throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "failed.", isTransient);

        var results = await stand.Indexer.ComputeBatchAsync([new(Value, Context), new(Value, CreateContext(name: "v2"))], Ct);

        Assert.All(results, static x => Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, x.Error!.Code));
        Assert.Equal(calls, stand.KmsA.Calls);
    }

    [Fact]
    public async Task Should_Refuse_Batch_When_It_Is_Too_Large()
    {
        using var stand = new Stand();
        var items = Enumerable.Repeat(new SearchIndexItem(Value, Context), EnvelopeBatch.MaxCount + 1).ToArray();

        await Assert.ThrowsAsync<ArgumentException>(() => stand.Indexer.ComputeBatchAsync(items, Ct));
        Assert.All(await stand.Indexer.ComputeBatchAsync(items[1..], Ct), static x => Assert.True(x.IsSuccess));
        Assert.Equal([EnvelopeBatch.MaxCount], stand.KmsA.Batches);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Clear_Digests_When_Call_Has_Finished(bool isFailed)
    {
        using var stand = new Stand();
        var expected = SearchIndexInput.ComputeDigest(Context, Value);
        stand.KmsA.Before = _ =>
        {
            Assert.All(stand.KmsA.Digests, x => Assert.Equal(expected, x.ToArray()));
            return isFailed ? throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "failed.") : Task.CompletedTask;
        };

        var result = Assert.Single(await stand.Indexer.ComputeBatchAsync([new(Value, Context)], Ct));

        Assert.Equal(!isFailed, result.IsSuccess);
        Assert.Equal(new byte[32], Assert.Single(stand.KmsA.Digests).ToArray());
    }

    [Fact]
    public async Task Should_Propagate_Cancellation_When_Caller_Cancels()
    {
        using var stand = new Stand();
        using var source = new CancellationTokenSource();
        stand.KmsA.Before = async ct =>
        {
            await source.CancelAsync();
            ct.ThrowIfCancellationRequested();
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stand.Indexer.ComputeAsync(Value, Context, source.Token));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => stand.Indexer.ComputeBatchAsync([new(Value, Context)], source.Token));
    }

    [Fact]
    public async Task Should_Equal_Index_Of_Utf8_Bytes_When_Value_Is_String()
    {
        using var stand = new Stand();
        const string text = "Łucja Ñandú 🔑";

        Assert.Equal(
            await stand.Indexer.ComputeAsync(Encoding.UTF8.GetBytes(text), Context, Ct),
            await stand.Indexer.ComputeStringAsync(text, Context, Ct));

        // The SDK does not normalize: one letter and a letter with a combining mark are different values.
        Assert.NotEqual(
            await stand.Indexer.ComputeStringAsync("\u00e9", Context, Ct),
            await stand.Indexer.ComputeStringAsync("e\u0301", Context, Ct));
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Clear_Temporary_Copy_When_Calculation_Ends(bool isSuccess)
    {
        ReadOnlyMemory<byte> copy = default;
        byte[] seen = [];
        var indexer = Substitute.For<ISearchIndexer>();
        indexer.ComputeAsync(default, default, Ct).ReturnsForAnyArgs(async call =>
        {
            copy = call.Arg<ReadOnlyMemory<byte>>();
            seen = copy.ToArray();
            await Task.Yield();
            return isSuccess ? new byte[32] : throw new KeyshiftPolicyException("test");
        });

        var exception = await Record.ExceptionAsync(() => indexer.ComputeStringAsync("secret", Context, Ct));

        Assert.Equal(isSuccess, exception is null);
        Assert.Equal("secret"u8.ToArray(), seen);
        Assert.Equal(new byte[6], copy.ToArray());
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    [InlineData(33)]
    public void Should_Refuse_Result_When_Index_Has_Wrong_Length(int length) =>
        Assert.Throws<ArgumentOutOfRangeException>("index", () => new SearchIndexResult(new byte[length]));

    [Fact]
    public async Task Should_Refuse_String_Without_Its_Characters_When_It_Is_Not_Valid_Unicode()
    {
        using var stand = new Stand();

        var error = await Assert.ThrowsAsync<ArgumentException>(
            () => stand.Indexer.ComputeStringAsync("marker\uD800", Context, Ct));

        Assert.StartsWith("LKS5106", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("marker", error.ToString(), StringComparison.Ordinal);
        Assert.Null(error.InnerException);
        Assert.Equal(0, stand.KmsA.Calls);
    }

    [Theory]
    [InlineData("")]
    [InlineData("V1")]
    [InlineData("marker/1")]
    [InlineData(null)]
    public void Should_Refuse_Context_When_Index_Name_Is_Invalid(string? name)
    {
        var error = Assert.Throws<ArgumentException>(() => SearchIndexContext.Create(TestKeyshift.Tenant, TestKeyshift.Purpose, name!));

        Assert.StartsWith("LKS5007", error.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("marker", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Apply_Rules_Of_Encryption_Context_And_Hide_Values()
    {
        Assert.ThrowsAny<ArgumentException>(() => CreateContext(tenant: Guid.Empty));
        Assert.ThrowsAny<ArgumentException>(() => SearchIndexContext.Create(TestKeyshift.Tenant, "", "v1"));
        Assert.Equal("SearchIndexContext", Context.ToString());
        Assert.Equal((false, "", ""), (default(SearchIndexContext).IsValid, default(SearchIndexContext).Purpose, default(SearchIndexContext).IndexName));
        Assert.DoesNotContain(TestKeyshift.Purpose, new SearchIndexItem(Value, Context).ToString(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Should_Record_Operation_Without_Route_When_Index_Is_Calculated()
    {
        var factory = new ServiceCollection().AddMetrics().BuildServiceProvider()
            .GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>();
        using var stand = new Stand(configureServices: x => x.AddSingleton(factory));
        using var durations = new MetricCollector<double>(factory, "Levante.Keyshift", "keyshift.operation.duration");
        using var records = new MetricCollector<long>(factory, "Levante.Keyshift", "keyshift.batch.records");

        await stand.Indexer.ComputeAsync(Value, Context, Ct);
        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => stand.Indexer.ComputeAsync(Value, CreateContext(name: "v2"), Ct));
        await stand.Indexer.ComputeBatchAsync([new(Value, Context), new(Value, CreateContext(name: "v2"))], Ct);

        Assert.Equal(
            [
                "operation=index outcome=success provider.id=kms-a",
                "operation=index outcome=policy_violation",
                "operation=index_batch outcome=failed_records",
            ],
            durations.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
        Assert.Equal(
            [
                "operation=index_batch outcome=success provider.id=kms-a",
                "operation=index_batch outcome=policy_violation",
            ],
            records.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
    }

    private static string Format(IEnumerable<KeyValuePair<string, object?>> tags) =>
        string.Join(' ', tags.OrderBy(static x => x.Key, StringComparer.Ordinal).Select(static x => $"{x.Key}={x.Value}"));

    private static byte[] Hex(JsonElement element, string name) => Convert.FromHexString(element.GetProperty(name).GetString()!);

    private static SearchIndexContext CreateContext(
        Guid? tenant = null, string purpose = TestKeyshift.Purpose, string name = "v1") =>
        SearchIndexContext.Create(tenant ?? TestKeyshift.Tenant, purpose, name);

    private static void Configure(KeyshiftOptions options)
    {
        TestKeyshift.WriteToA(options);
        options.Policies[0].Indexes.Add(new SearchIndexOptions { Name = "v1", ProviderId = "kms-a", KeyId = IndexKey });
    }

    private sealed class Stand : IDisposable
    {
        private readonly ServiceProvider _services;

        public Stand(
            Action<KeyshiftOptions>? configure = null, params string[] keys)
            : this(configure, null, keys)
        {
        }

        public Stand(Action<IServiceCollection> configureServices)
            : this(null, configureServices)
        {
        }

        private Stand(Action<KeyshiftOptions>? configure, Action<IServiceCollection>? configureServices, params string[] keys)
        {
            var kms = new InMemoryKeyWrappingProvider("kms-a");
            foreach (var key in (string[])[TestKeyshift.Key, IndexKey, SecondIndexKey, .. keys])
            {
                kms.AddKey(key, SHA256.HashData(Encoding.UTF8.GetBytes(key)));
            }

            KmsA = new RecordingProvider(kms);
            _services = TestKeyshift.CreateServices([KmsA], x =>
            {
                x.AddKeyshift(options =>
                {
                    Configure(options);
                    configure?.Invoke(options);
                });
                configureServices?.Invoke(x);
            });
        }

        public RecordingProvider KmsA { get; }

        public ISearchIndexer Indexer => _services.GetRequiredService<ISearchIndexer>();

        public void Dispose() => _services.Dispose();
    }
}
