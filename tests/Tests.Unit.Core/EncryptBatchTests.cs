using Levante.Keyshift.Format;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using NSubstitute;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class EncryptBatchTests : IDisposable
{
    private const string OtherPurpose = "other";

    private readonly RecordingProvider _a = new(new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key));
    private readonly RecordingProvider _b = new(new InMemoryKeyWrappingProvider("kms-b").AddKey(TestKeyshift.Key));
    private readonly RecordingProvider _plain = new(new KeyWrapPaddedProvider("kms-c").AddKey(TestKeyshift.Key));
    private readonly List<ServiceProvider> _services = [];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _services.ForEach(static x => x.Dispose());

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm)]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305)]
    public async Task Should_Encrypt_All_Records_In_Order_With_One_Request(int algorithmId)
    {
        Assert.SkipUnless(Crypto.EnvelopeCipher.IsSupported(algorithmId), "The platform does not have this cipher.");
        var policy = CreatePolicy("kms-a");
        policy.Write!.AlgorithmId = algorithmId;
        var encryptor = Create(policy);
        var items = CreateItems(5);

        var result = await encryptor.EncryptBatchAsync(items, Ct);

        Assert.Equal([5], _a.Batches);
        Assert.Equal(1, _a.Calls);
        AssertKeysCleared(_a, 5);
        await AssertReadableAsync(encryptor, items, result);
        Assert.All(result, x => Assert.Equal(algorithmId, EnvelopeReader.Read(x.Envelope!.Value.Span).AlgorithmId));
    }

    [Fact]
    public async Task Should_Use_Own_Key_And_Nonce_For_Each_Record_When_Data_And_Context_Are_The_Same()
    {
        var item = CreateItems(1)[0];
        var keys = new List<byte[]>();
        _a.AfterBatch = () => keys.AddRange(_a.BatchKeys.Select(static x => x.DangerousGetBuffer().ToArray()));

        var result = await Create(CreatePolicy("kms-a")).EncryptBatchAsync([item, item, item], Ct);

        Assert.Equal(3, keys.Select(Convert.ToHexString).Distinct().Count());
        foreach (var field in new Func<EnvelopeLayout, Range>[] { static x => x.Nonce, static x => x.WrappedKey, static x => x.Ciphertext })
        {
            Assert.Equal(3, result.Select(x => Convert.ToHexString(
                x.Envelope!.Value.Span[field(EnvelopeReader.Read(x.Envelope.Value.Span))])).Distinct().Count());
        }
    }

    [Fact]
    public async Task Should_Report_Same_Error_As_Single_Call_When_Some_Records_Are_Not_Allowed()
    {
        var policy = CreatePolicy("kms-a");
        policy.MaxPlaintextSize = 110;
        var items = CreateItems(4);
        items[1] = items[1] with { Plaintext = new byte[111] };
        items[2] = items[2] with { Context = EncryptionContext.Create(TestKeyshift.Tenant, "unknown", "x") };
        items[3] = items[3] with { Plaintext = new byte[110] };
        var encryptor = Create(policy);

        var result = await encryptor.EncryptBatchAsync(items, Ct);

        // Records rejected by the policy are not sent.
        Assert.Equal([2], _a.Batches);
        AssertKeysCleared(_a, 2);
        Assert.Equal([true, false, false, true], result.Select(static x => x.IsSuccess));
        await AssertReadableAsync(encryptor, [items[0], items[3]], [result[0], result[3]]);
        foreach (var i in new[] { 1, 2 })
        {
            var expected = await Assert.ThrowsAsync<KeyshiftPolicyException>(
                () => encryptor.EncryptAsync(items[i].Plaintext, items[i].Context, Ct));
            Assert.Null(result[i].Envelope);
            Assert.Equal((expected.GetType(), expected.Message), (result[i].Error!.GetType(), result[i].Error!.Message));
        }
    }

    [Fact]
    public async Task Should_Not_Call_Kms_When_No_Record_Is_Allowed()
    {
        var context = EncryptionContext.Create(TestKeyshift.Tenant, "unknown", "x");

        var result = await Create(CreatePolicy("kms-a")).EncryptBatchAsync([new EncryptBatchItem(new byte[1], context)], Ct);

        Assert.Equal(KeyshiftErrorCode.PolicyViolation, Assert.Single(result).Error?.Code);
        Assert.Equal(0, _a.Calls);
    }

    [Fact]
    public async Task Should_Send_One_Request_To_Each_Kms_And_Fail_Only_Records_Of_Unavailable_One()
    {
        var items = CreateItems(4);
        items[1] = ToOther(items[1]);
        items[3] = ToOther(items[3]);
        _b.Before = Fail;
        var encryptor = Create(CreatePolicy("kms-a"), CreatePolicy("kms-b", OtherPurpose));

        var result = await encryptor.EncryptBatchAsync(items, Ct);

        Assert.Equal([2], _a.Batches);
        Assert.Equal([2], _b.Batches);
        Assert.Equal([true, false, true, false], result.Select(static x => x.IsSuccess));
        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, result[1].Error!.Code);
        await AssertReadableAsync(encryptor, [items[0], items[2]], [result[0], result[2]]);
        AssertKeysCleared(_b, 2);
    }

    [Fact]
    public async Task Should_Clear_Keys_Of_Encrypted_Records_Before_Next_Kms_Is_Called()
    {
        var items = CreateItems(2);
        items[1] = ToOther(items[1]);
        var isChecked = false;
        _b.Before = _ =>
        {
            AssertKeysCleared(_a, 1);
            isChecked = true;
            return Task.CompletedTask;
        };

        await Create(CreatePolicy("kms-a"), CreatePolicy("kms-b", OtherPurpose)).EncryptBatchAsync(items, Ct);

        Assert.True(isChecked);
    }

    [Theory]
    [InlineData("missing", KeyshiftErrorCode.ProviderRejected, "different number")]
    [InlineData("extra", KeyshiftErrorCode.ProviderRejected, "different number")]
    [InlineData("empty", KeyshiftErrorCode.ProviderRejected, "invalid length")]
    [InlineData("large", KeyshiftErrorCode.ProviderRejected, "invalid length")]
    [InlineData("exception", KeyshiftErrorCode.ProviderRejected, "unexpected provider failure")]
    public async Task Should_Return_No_Envelopes_When_Provider_Breaks_Contract(
        string violation, KeyshiftErrorCode code, string message)
    {
        _a.ChangeWrappedBatch = results => violation switch
        {
            "missing" => [results[0]],
            "extra" => [.. results, results[0]],
            "empty" => [.. results.Select(static _ => default(WrapBatchResult))],
            "large" => [.. results.Select(static _ => new WrapBatchResult(new byte[EnvelopeFormat.MaxWrappedKeySize + 1]))],
            _ => throw new InvalidOperationException("marker"),
        };

        var result = await Create(CreatePolicy("kms-a")).EncryptBatchAsync(CreateItems(2), Ct);

        Assert.Equal(2, result.Count);
        Assert.All(result, x =>
        {
            Assert.Null(x.Envelope);
            Assert.Equal(code, x.Error?.Code);
            Assert.Contains(message, x.Error!.Message, StringComparison.Ordinal);
        });
        AssertKeysCleared(_a, 2);
    }

    [Fact]
    public async Task Should_Fail_Only_Record_That_Kms_Rejected()
    {
        var error = new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "marker");
        _a.ChangeWrappedBatch = x => [x[0], new WrapBatchResult(default, error), x[2]];
        var items = CreateItems(3);
        var encryptor = Create(CreatePolicy("kms-a"));

        var result = await encryptor.EncryptBatchAsync(items, Ct);

        AssertKeysCleared(_a, 3);
        Assert.Same(error, result[1].Error);
        Assert.Null(result[1].Envelope);
        await AssertReadableAsync(encryptor, [items[0], items[2]], [result[0], result[2]]);
    }

    [Fact]
    public async Task Should_Return_Nothing_And_Clear_Keys_When_Canceled_At_Second_Kms()
    {
        var items = CreateItems(2);
        items[1] = ToOther(items[1]);
        using var source = new CancellationTokenSource();
        _b.AfterBatch = () =>
        {
            source.Cancel();
            source.Token.ThrowIfCancellationRequested();
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Create(CreatePolicy("kms-a"), CreatePolicy("kms-b", OtherPurpose)).EncryptBatchAsync(items, source.Token));

        AssertKeysCleared(_a, 1);
        AssertKeysCleared(_b, 1);
    }

    [Fact]
    public async Task Should_Check_Cancellation_When_Batch_Is_Empty()
    {
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Create(CreatePolicy("kms-a")).EncryptBatchAsync([], new CancellationToken(canceled: true)));
    }

    [Fact]
    public async Task Should_Check_Limits_Before_Any_Call()
    {
        var encryptor = Create(CreatePolicy("kms-a"));
        var item = CreateItems(1)[0];
        var half = item with { Plaintext = new byte[EnvelopeBatch.MaxTotalSize / 2] };
        EncryptBatchItem[] tooMany = [.. Enumerable.Repeat(item, EnvelopeBatch.MaxCount + 1)];

        async Task AssertRejectedAsync(string message, params EncryptBatchItem[] items) => Assert.StartsWith(
            message,
            (await Assert.ThrowsAsync<ArgumentException>(() => encryptor.EncryptBatchAsync(items, Ct))).Message,
            StringComparison.Ordinal);

        await AssertRejectedAsync("LKS5005", tooMany);
        await AssertRejectedAsync("LKS5006: the data of a batch", half, half, item);
        await AssertRejectedAsync("LKS5004", item, item with { Context = default });
        await Assert.ThrowsAsync<ArgumentNullException>(() => encryptor.EncryptBatchAsync(null!, Ct));
        Assert.Empty(await encryptor.EncryptBatchAsync([], Ct));
        Assert.Equal(0, _a.Calls);

        Assert.All(await encryptor.EncryptBatchAsync([.. tooMany.Skip(1)], Ct), static x => Assert.True(x.IsSuccess));
        Assert.All(await encryptor.EncryptBatchAsync([half, half], Ct), static x => Assert.True(x.IsSuccess));
    }

    [Fact]
    public async Task Should_Not_Change_Data_Of_Caller()
    {
        var data = Data(0);

        await Create(CreatePolicy("kms-a")).EncryptBatchAsync([new EncryptBatchItem(data, TestKeyshift.Context)], Ct);

        Assert.Equal(Data(0), data);
    }

    [Fact]
    public async Task Should_Call_One_By_One_When_Provider_Has_No_Batches()
    {
        var items = CreateItems(3);
        var encryptor = Create(CreatePolicy("kms-c"));

        var result = await encryptor.EncryptBatchAsync(items, Ct);

        Assert.Equal(3, _plain.Calls);
        await AssertReadableAsync(encryptor, items, result);

        var calls = _plain.Calls;
        _plain.Before = Fail;
        var failed = await encryptor.EncryptBatchAsync(items, Ct);
        Assert.Equal(calls + 1, _plain.Calls);
        Assert.All(failed, static x => Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, x.Error?.Code));
    }

    [Fact]
    public async Task Should_Use_Key_Of_Each_Tenant()
    {
        var tenants = Enumerable.Range(0, 3).Select(static _ => Guid.NewGuid()).ToArray();
        var inner = new InMemoryKeyWrappingProvider("kms-a");
        Array.ForEach(tenants, x => inner.AddKey($"key-{x:N}"));
        var provider = new RecordingProvider(inner);
        var encryptor = Create(
            [
                new PolicyOptions
                {
                    Purpose = TestKeyshift.Purpose,
                    Tenants = new TenantOptions { Mode = TenantMode.KeyTemplate },
                    Write = new RouteOptions { ProviderId = "kms-a", KeyId = "key-{tenant}" },
                },
            ],
            provider);
        EncryptBatchItem[] items = [.. Enumerable.Range(0, 6).Select(i => new EncryptBatchItem(
            Data(i), EncryptionContext.Create(tenants[i % 3], TestKeyshift.Purpose, $"obj-{i}")))];

        var result = await encryptor.EncryptBatchAsync(items, Ct);

        Assert.Equal([2, 2, 2], provider.Batches);
        await AssertReadableAsync(encryptor, items, result);
    }

    [Fact]
    public async Task Should_Report_That_Batches_Are_Not_Supported_When_Implementation_Is_Older()
    {
        IEnvelopeEncryptor older = new OlderEncryptor();

        var error = await Assert.ThrowsAsync<NotSupportedException>(() => older.EncryptBatchAsync([], Ct));

        Assert.StartsWith("LKS5105", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Should_Return_Prepared_Results_When_Encryptor_Is_Replaced()
    {
        var error = new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "test");
        var encryptor = Substitute.For<IEnvelopeEncryptor>();
        encryptor.EncryptBatchAsync([], Ct).ReturnsForAnyArgs([new EncryptItemResult(new byte[] { 1, 2 }), new EncryptItemResult(error)]);

        var result = await encryptor.EncryptBatchAsync([], Ct);

        Assert.Equal([true, false], result.Select(static x => x.IsSuccess));
        Assert.Equal<byte>([1, 2], result[0].Envelope!.Value.ToArray());
        Assert.Null(result[0].Error);
        Assert.Same(error, result[1].Error);
        Assert.Null(result[1].Envelope);
        Assert.Throws<ArgumentNullException>(static () => new EncryptItemResult((KeyshiftException)null!));
    }

    private static byte[] Data(int index) => [.. Enumerable.Range(0, 100 + index).Select(x => (byte)(x + index))];

    private static EncryptBatchItem[] CreateItems(int count) =>
        [.. Enumerable.Range(0, count).Select(static i => new EncryptBatchItem(
            Data(i), EncryptionContext.Create(Guid.NewGuid(), TestKeyshift.Purpose, $"obj-{i}")))];

    private static EncryptBatchItem ToOther(EncryptBatchItem item) =>
        item with { Context = EncryptionContext.Create(item.Context.TenantId, OtherPurpose, item.Context.ResourceId) };

    private static PolicyOptions CreatePolicy(string providerId, string purpose = TestKeyshift.Purpose)
    {
        var policy = TestKeyshift.CreatePolicy(providerId);
        policy.Purpose = purpose;
        return policy;
    }

    private static Task Fail(CancellationToken cancellationToken) =>
        throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "disabled.", isTransient: true);

    private static void AssertKeysCleared(RecordingProvider provider, int count)
    {
        Assert.Equal(count, provider.BatchKeys.Count);
        Assert.All(provider.BatchKeys, static x =>
        {
            Assert.False(x.HasValue);
            Assert.False(x.DangerousGetBuffer().ContainsAnyExcept((byte)0));
        });
    }

    /// <summary>Single and batch reads accept what a batch has written.</summary>
    private static async Task AssertReadableAsync(
        IEnvelopeEncryptor encryptor, EncryptBatchItem[] items, IReadOnlyList<EncryptItemResult> result)
    {
        Assert.Equal(items.Length, result.Count);
        using var batch = await encryptor.DecryptBatchAsync(
            [.. result.Select((x, i) => new EnvelopeBatchItem(x.Envelope!.Value, items[i].Context))], Ct);
        for (var i = 0; i < items.Length; i++)
        {
            Assert.True(result[i].IsSuccess);
            using var single = await encryptor.DecryptAsync(result[i].Envelope!.Value, items[i].Context, Ct);
            Assert.Equal(items[i].Plaintext.ToArray(), single.Span.ToArray());
            Assert.Equal(items[i].Plaintext.ToArray(), batch[i].Plaintext!.Span.ToArray());
        }
    }

    private IEnvelopeEncryptor Create(params PolicyOptions[] policies) => Create(policies, _a, _b, _plain);

    private IEnvelopeEncryptor Create(PolicyOptions[] policies, params IKeyWrappingProvider[] providers)
    {
        _services.Add(TestKeyshift.CreateServices(
            providers, x => x.AddKeyshift(options => Array.ForEach(policies, options.Policies.Add))));
        return _services[^1].GetRequiredService<IEnvelopeEncryptor>();
    }

    /// <summary>Implementation written before the method was added.</summary>
    private sealed class OlderEncryptor : IEnvelopeEncryptor
    {
        public Task<byte[]> EncryptAsync(
            ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public Task<int> EncryptAsync(
            ReadOnlyMemory<byte> plaintext,
            EncryptionContext context,
            System.Buffers.IBufferWriter<byte> destination,
            CancellationToken cancellationToken) => throw new NotSupportedException();

        public Task<SensitiveBuffer> DecryptAsync(
            ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken) =>
            throw new NotSupportedException();

        public int GetMaxEnvelopeSize(int plaintextLength) => throw new NotSupportedException();
    }
}
