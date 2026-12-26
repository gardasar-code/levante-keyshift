using System.Reflection;
using Levante.Keyshift.Format;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class EnvelopeBatchTests : IDisposable
{
    private readonly InMemoryKeyWrappingProvider _innerA = new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key);
    private readonly RecordingProvider _a;
    private readonly RecordingProvider _b = new(new InMemoryKeyWrappingProvider("kms-b").AddKey(TestKeyshift.Key));
    private readonly RecordingProvider _plain = new(new KeyWrapPaddedProvider("kms-c").AddKey(TestKeyshift.Key));
    private readonly List<ServiceProvider> _services = [];

    public EnvelopeBatchTests() => _a = new RecordingProvider(_innerA);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _services.ForEach(static x => x.Dispose());

    [Fact]
    public async Task Should_Decrypt_All_Records_In_Order_With_One_Request()
    {
        var items = await EncryptAsync("kms-a", 5);

        using var result = await Encryptor("kms-a").DecryptBatchAsync(items, Ct);

        Assert.Equal([5], _a.Batches);
        Assert.Equal(5, result.Count);
        Assert.All(result, static (x, i) =>
        {
            Assert.True(x.IsSuccess);
            Assert.Equal(Data(i), x.Plaintext.Span.ToArray());
        });
        AssertKeysCleared(_a, 5);
    }

    [Fact]
    public async Task Should_Zero_All_Data_When_Batch_Is_Disposed()
    {
        var result = await Encryptor("kms-a").DecryptBatchAsync(await EncryptAsync("kms-a", 2), Ct);
        var plaintext = result[1].Plaintext!.Memory;

        result.Dispose();

        Assert.All(plaintext.ToArray(), static x => Assert.Equal(0, x));
        Assert.Throws<ObjectDisposedException>(() => result[0].Plaintext!.Memory);
    }

    [Fact]
    public async Task Should_Report_Same_Error_As_Single_Call_When_Some_Records_Are_Bad()
    {
        var items = await EncryptAsync("kms-a", 7);
        items[1] = items[1] with { Envelope = new byte[] { 1, 2, 3 } };
        items[2] = Corrupt(items[2], static x => x.Ciphertext);
        items[3] = Corrupt(items[3], static x => x.WrappedKey);
        items[4] = items[4] with { Context = items[5].Context };
        items[5] = items[5] with { Context = EncryptionContext.Create(TestKeyshift.Tenant, "unknown", "x") };
        var encryptor = Encryptor("kms-a");

        using var result = await encryptor.DecryptBatchAsync(items, Ct);

        Assert.Equal([0, 6], Enumerable.Range(0, 7).Where(i => result[i].IsSuccess));
        Assert.Equal(Data(6), result[6].Plaintext!.Span.ToArray());
        foreach (var i in new[] { 1, 2, 3, 4, 5 })
        {
            var expected = await Assert.ThrowsAnyAsync<KeyshiftException>(
                () => encryptor.DecryptAsync(items[i].Envelope, items[i].Context, Ct));
            Assert.Null(result[i].Plaintext);
            Assert.Equal((expected.GetType(), expected.Message), (result[i].Error!.GetType(), result[i].Error!.Message));
        }

        // Records rejected by the format or the policy are not sent.
        Assert.Equal([5], _a.Batches);
        AssertKeysCleared(_a, 5);
    }

    [Fact]
    public async Task Should_Not_Call_Kms_When_Route_Of_Record_Is_Not_Allowed()
    {
        var foreign = (await EncryptAsync("kms-b", 1))[0];
        EnvelopeBatchItem[] items = [foreign, foreign with { Envelope = new byte[] { 1, 2, 3 } }];
        var calls = (_a.Calls, _b.Calls);

        using var read = await Encryptor("kms-a").DecryptBatchAsync(items, Ct);
        var moved = await Migrator("kms-a").MigrateBatchAsync(items, Ct);

        KeyshiftErrorCode?[] expected = [KeyshiftErrorCode.PolicyViolation, KeyshiftErrorCode.InvalidEnvelope];
        Assert.Equal(expected, read.Select(static x => x.Error?.Code));
        Assert.Equal(expected, moved.Select(static x => x.Error?.Code));
        Assert.Equal(calls, (_a.Calls, _b.Calls));
    }

    [Fact]
    public async Task Should_Send_One_Request_To_Each_Kms_And_Fail_Only_Records_Of_Unavailable_One()
    {
        var a = await EncryptAsync("kms-a", 2);
        var b = await EncryptAsync("kms-b", 2);
        EnvelopeBatchItem[] items = [a[0], b[0], a[1], b[1]];
        _b.Before = Fail;

        using var result = await Encryptor("kms-a", "kms-b").DecryptBatchAsync(items, Ct);

        Assert.Equal([2], _a.Batches);
        Assert.Equal([2], _b.Batches);
        Assert.Equal([true, false, true, false], result.Select(static x => x.IsSuccess));
        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, result[1].Error!.Code);
        Assert.Equal(Data(1), result[2].Plaintext!.Span.ToArray());
    }

    [Theory]
    [InlineData("missing")]
    [InlineData("extra")]
    [InlineData("null")]
    [InlineData("exception")]
    [InlineData("silent")]
    public async Task Should_Reject_Whole_Batch_When_Provider_Breaks_Unwrap_Contract(string violation)
    {
        var items = await EncryptAsync("kms-a", 3);
        _a.ChangeUnwrappedBatch = errors => violation switch
        {
            "missing" => [.. errors.Skip(1)],
            "extra" => [.. errors, default],
            "null" => null!,
            "exception" => throw new InvalidOperationException("marker"),
            _ => [default, default, default],
        };
        if (violation == "silent")
        {
            // The provider reports success for keys that it has not written.
            items = Array.ConvertAll(items, static x => Corrupt(x, static layout => layout.WrappedKey));
        }

        using var result = await Encryptor("kms-a").DecryptBatchAsync(items, Ct);

        Assert.All(result, static x => Assert.Equal(KeyshiftErrorCode.ProviderRejected, x.Error?.Code));
        AssertKeysCleared(_a, 3);
    }

    [Theory]
    [InlineData("missing", KeyshiftErrorCode.ProviderRejected, "different number")]
    [InlineData("extra", KeyshiftErrorCode.ProviderRejected, "different number")]
    [InlineData("large", KeyshiftErrorCode.ProviderRejected, "invalid length")]
    [InlineData("error", KeyshiftErrorCode.KeyUnavailable, "marker")]
    public async Task Should_Reject_Whole_Batch_When_Target_Breaks_Wrap_Contract(
        string violation, KeyshiftErrorCode code, string message)
    {
        var items = await EncryptAsync("kms-a", 2);
        _b.ChangeWrappedBatch = results => violation switch
        {
            "missing" => [results[0]],
            "extra" => [.. results, results[0]],
            "large" => [.. results.Select(static _ => new WrapBatchResult(new byte[EnvelopeFormat.MaxWrappedKeySize + 1]))],
            _ => [.. results.Select(static x => x with { Error = new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "marker") })],
        };

        var result = await Migrator("kms-b", "kms-a").MigrateBatchAsync(items, Ct);

        Assert.All(result, x =>
        {
            Assert.Equal(code, x.Error?.Code);
            Assert.Contains(message, x.Error!.Message, StringComparison.Ordinal);
        });
        Assert.Equal([2], _b.Batches);
        AssertKeysCleared(_b, 2);
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    [InlineData(3)]
    public async Task Should_Clear_Keys_When_Migration_Is_Canceled_After_Any_Step(int step)
    {
        var items = await EncryptAsync("kms-a", 2);
        using var source = new CancellationTokenSource();
        void CancelAtStep()
        {
            if (_a.Batches.Count + _b.Batches.Count == step)
            {
                source.Cancel();
                source.Token.ThrowIfCancellationRequested();
            }
        }

        _a.AfterBatch = _b.AfterBatch = CancelAtStep;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Migrator("kms-b", "kms-a").MigrateBatchAsync(items, source.Token));

        AssertKeysCleared(_a, 2);
        AssertKeysCleared(_b, 2 * (step - 1));
    }

    [Fact]
    public async Task Should_Clear_Keys_When_Reading_Is_Canceled_At_Second_Kms()
    {
        EnvelopeBatchItem[] items = [.. await EncryptAsync("kms-a", 2), .. await EncryptAsync("kms-b", 2)];
        using var source = new CancellationTokenSource();
        _b.AfterBatch = () =>
        {
            source.Cancel();
            source.Token.ThrowIfCancellationRequested();
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => Encryptor("kms-a", "kms-b").DecryptBatchAsync(items, source.Token));

        AssertKeysCleared(_a, 2);
        AssertKeysCleared(_b, 2);
    }

    [Fact]
    public async Task Should_Zero_Decrypted_Data_When_Reading_Is_Canceled_At_Second_Kms()
    {
        EnvelopeBatchItem[] items = [.. await EncryptAsync("kms-a", 2), .. await EncryptAsync("kms-b", 2)];
        using var source = new CancellationTokenSource();
        var release = new TaskCompletionSource();
        _b.Before = async ct =>
        {
            await release.Task;
            ct.ThrowIfCancellationRequested();
        };
        var running = Encryptor("kms-a", "kms-b").DecryptBatchAsync(items, source.Token);
        var plaintexts = FindDecrypted(running);
        Assert.Equal([Data(0), Data(1)], plaintexts.Select(static x => x.ToArray()));

        await source.CancelAsync();
        release.SetResult();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);
        Assert.All(plaintexts, static x => Assert.False(x.Span.ContainsAnyExcept((byte)0)));
    }

    [Theory]
    [InlineData("kms-a")]
    [InlineData("kms-c")]
    public async Task Should_Use_Key_Of_Each_Tenant_And_Call_Unavailable_Kms_Once(string providerId)
    {
        var tenants = Enumerable.Range(0, 3).Select(static _ => Guid.NewGuid()).ToArray();
        var minimal = new KeyWrapPaddedProvider("kms-c");
        foreach (var tenant in tenants)
        {
            _innerA.AddKey($"key-{tenant:N}");
            minimal.AddKey($"key-{tenant:N}");
        }

        var source = providerId == "kms-a" ? _a : new RecordingProvider(minimal);
        var inner = new InMemoryKeyWrappingProvider("kms-b");
        Array.ForEach(tenants, x => inner.AddKey($"key-{x:N}"));
        var target = new RecordingProvider(inner);
        var writer = CreateForTenants(source, source);
        var items = new EnvelopeBatchItem[6];
        for (var i = 0; i < items.Length; i++)
        {
            var context = EncryptionContext.Create(tenants[i % 3], TestKeyshift.Purpose, $"obj-{i}");
            items[i] = new EnvelopeBatchItem(
                await writer.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(Data(i), context, Ct), context);
        }

        using var read = await writer.GetRequiredService<IEnvelopeEncryptor>().DecryptBatchAsync(items, Ct);
        var moved = await CreateForTenants(target, source).GetRequiredService<IEnvelopeMigrator>().MigrateBatchAsync(items, Ct);

        Assert.All(read, static (x, i) => Assert.Equal(Data(i), x.Plaintext!.Span.ToArray()));
        Assert.Equal([2, 2, 2, 2, 2, 2], target.Batches);
        await AssertReadableAsync(CreateForTenants(target, target).GetRequiredService<IEnvelopeEncryptor>(), items, moved);

        var calls = source.Calls;
        source.Before = Fail;
        using var failed = await writer.GetRequiredService<IEnvelopeEncryptor>().DecryptBatchAsync(items, Ct);
        Assert.Equal(calls + 1, source.Calls);
        Assert.All(failed, static x => Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, x.Error?.Code));
    }

    [Fact]
    public async Task Should_Check_Limits_Before_Any_Call()
    {
        var item = (await EncryptAsync("kms-a", 1))[0];
        var large = item with { Envelope = new byte[EnvelopeFormat.MaxEnvelopeSize] };
        var encryptor = Encryptor("kms-a");
        var migrator = Migrator("kms-b", "kms-a");
        EnvelopeBatchItem[] tooMany = [.. Enumerable.Repeat(item, EnvelopeBatch.MaxCount + 1)];

        Assert.StartsWith("LKS5005", (await Assert.ThrowsAsync<ArgumentException>(() => encryptor.DecryptBatchAsync(tooMany, Ct))).Message, StringComparison.Ordinal);
        Assert.StartsWith("LKS5005", (await Assert.ThrowsAsync<ArgumentException>(() => migrator.MigrateBatchAsync(tooMany, Ct))).Message, StringComparison.Ordinal);
        Assert.StartsWith("LKS5006", (await Assert.ThrowsAsync<ArgumentException>(() => encryptor.DecryptBatchAsync([large, large], Ct))).Message, StringComparison.Ordinal);
        Assert.StartsWith("LKS5004", (await Assert.ThrowsAsync<ArgumentException>(
            () => encryptor.DecryptBatchAsync([item, item with { Context = default }], Ct))).Message, StringComparison.Ordinal);
        Assert.Empty(await encryptor.DecryptBatchAsync([], Ct));
        Assert.Empty(await migrator.MigrateBatchAsync([], Ct));
        Assert.Empty(_a.Batches);

        using var full = await encryptor.DecryptBatchAsync([.. tooMany.Skip(1)], Ct);
        Assert.All(full, static x => Assert.True(x.IsSuccess));
    }

    [Fact]
    public async Task Should_Accept_Batch_When_Its_Size_Is_Exactly_The_Limit()
    {
        var half = new EnvelopeBatchItem(new byte[EnvelopeBatch.MaxTotalSize / 2], TestKeyshift.Context);

        using var result = await Encryptor("kms-a").DecryptBatchAsync([half, half], Ct);

        Assert.All(result, static x => Assert.Equal(KeyshiftErrorCode.InvalidEnvelope, x.Error?.Code));
    }

    [Fact]
    public async Task Should_Call_One_By_One_When_Provider_Has_No_Batches()
    {
        var items = await EncryptAsync("kms-c", 3);
        items[1] = Corrupt(items[1], static x => x.WrappedKey);
        var calls = _plain.Calls;

        using var result = await Encryptor("kms-c").DecryptBatchAsync(items, Ct);

        Assert.Equal(calls + 3, _plain.Calls);
        Assert.Equal([true, false, true], result.Select(static x => x.IsSuccess));
    }

    [Fact]
    public async Task Should_Not_Repeat_Calls_To_Unavailable_Kms_When_Provider_Has_No_Batches()
    {
        var items = await EncryptAsync("kms-c", 3);
        var calls = _plain.Calls;
        _plain.Before = Fail;

        using var result = await Encryptor("kms-c").DecryptBatchAsync(items, Ct);

        Assert.Equal(calls + 1, _plain.Calls);
        Assert.All(result, static x => Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, x.Error?.Code));
    }

    [Fact]
    public async Task Should_Move_All_Records_With_Three_Requests()
    {
        var items = await EncryptAsync("kms-a", 4);

        var result = await Migrator("kms-b", "kms-a").MigrateBatchAsync(items, Ct);

        // Unwrap at the source; wrap and verify at the target.
        Assert.Equal([4], _a.Batches);
        Assert.Equal([4, 4], _b.Batches);
        Assert.All(result, static x => Assert.Equal(MigrationAction.Rewrapped, x.Result?.Action));
        AssertKeysCleared(_a, 4);
        AssertKeysCleared(_b, 8);
        _a.Before = Fail;
        await AssertReadableAsync(Encryptor("kms-b"), items, result);
        Assert.All(items, (x, i) => Assert.Equal(Payload(x.Envelope), Payload(result[i].Result!.Value.Envelope)));
    }

    [Fact]
    public async Task Should_Move_Good_Records_When_Some_Are_Damaged()
    {
        var items = await EncryptAsync("kms-a", 4);
        items[0] = Corrupt(items[0], static x => x.WrappedKey);
        items[2] = Corrupt(items[2], static x => x.Ciphertext);

        var result = await Migrator("kms-b", "kms-a").MigrateBatchAsync(items, Ct);

        // A record with damaged data is not moved, exactly as in single migration.
        Assert.Equal([2, 2], _b.Batches);
        Assert.Equal(
            [KeyshiftErrorCode.ProviderRejected, null, KeyshiftErrorCode.AuthenticationFailed, null],
            result.Select(static x => x.Error?.Code));
        await AssertReadableAsync(Encryptor("kms-b"), [items[1], items[3]], [result[1], result[3]], [1, 3]);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Not_Return_Envelopes_When_Target_Mixes_Up_Wrapped_Keys(bool ignoresBinding)
    {
        // Without a binding the target unwraps the swapped keys, and only the commitment shows the mistake.
        var target = new RecordingProvider(new InMemoryKeyWrappingProvider("kms-b").AddKey(TestKeyshift.Key))
        {
            Capabilities = ignoresBinding ? ProviderCapabilities.Batch : _b.Capabilities,
            ChangeWrappedBatch = static x => [x[1], x[0], x[2]],
        };
        var items = await EncryptAsync("kms-a", 3);

        var result = await Create(["kms-b", "kms-a"], _a, target).GetRequiredService<IEnvelopeMigrator>().MigrateBatchAsync(items, Ct);

        Assert.Equal(
            [KeyshiftErrorCode.ProviderRejected, KeyshiftErrorCode.ProviderRejected, null], result.Select(static x => x.Error?.Code));
        AssertKeysCleared(target, 6);
    }

    [Fact]
    public async Task Should_Reject_Record_When_Target_Returns_Empty_Wrapped_Key()
    {
        _b.ChangeWrappedBatch = static x => [default, x[1]];

        var result = await Migrator("kms-b", "kms-a").MigrateBatchAsync(await EncryptAsync("kms-a", 2), Ct);

        Assert.Equal([KeyshiftErrorCode.ProviderRejected, null], result.Select(static x => x.Error?.Code));
    }

    [Fact]
    public async Task Should_Rotate_Move_And_Skip_In_One_Batch()
    {
        var old = await EncryptAsync("kms-a", 1);
        _innerA.RotateKey(TestKeyshift.Key);
        var current = await EncryptAsync("kms-a", 1);
        var foreign = await EncryptAsync("kms-b", 1);
        EnvelopeBatchItem[] items = [old[0], current[0], foreign[0]];

        var result = await Migrator("kms-a", "kms-b").MigrateBatchAsync(items, Ct);

        Assert.Equal(
            [MigrationAction.Rewrapped, MigrationAction.Unchanged, MigrationAction.Rewrapped],
            result.Select(static x => x.Result?.Action));
        Assert.Equal(current[0].Envelope, result[1].Result!.Value.Envelope);
        await AssertReadableAsync(Encryptor("kms-a"), items, result, [0, 0, 0]);
    }

    [Fact]
    public async Task Should_Clear_Keys_Before_Next_Kms_Is_Called()
    {
        EnvelopeBatchItem[] items = [.. await EncryptAsync("kms-a", 2), .. await EncryptAsync("kms-c", 1)];
        var isChecked = false;
        _plain.Before = _ =>
        {
            AssertKeysCleared(_a, 2);
            AssertKeysCleared(_b, 4);
            isChecked = true;
            return Task.CompletedTask;
        };

        var result = await Migrator("kms-b", "kms-a", "kms-c").MigrateBatchAsync(items, Ct);

        Assert.True(isChecked);
        Assert.All(result, static x => Assert.True(x.IsSuccess));
    }

    [Fact]
    public async Task Should_Clear_Source_Key_Before_Verification_When_One_Record_Is_Moved()
    {
        var item = (await EncryptAsync("kms-a", 1))[0];
        bool? hasKey = null;
        _b.BeforeUnwrap = () => hasKey = _a.LastKey!.HasValue;

        await Migrator("kms-b", "kms-a").MigrateAsync(item.Envelope, item.Context, Ct);

        Assert.False(hasKey);
    }

    [Fact]
    public async Task Should_Move_Record_From_Kms_Without_Batches()
    {
        var items = await EncryptAsync("kms-c", 2);

        var result = await Migrator("kms-b", "kms-c").MigrateBatchAsync(items, Ct);

        Assert.Equal([2, 2], _b.Batches);
        await AssertReadableAsync(Encryptor("kms-b"), items, result);
    }

    [Fact]
    public async Task Should_Move_Records_One_By_One_When_Target_Has_No_Batches()
    {
        var items = await EncryptAsync("kms-a", 2);

        var result = await Migrator("kms-c", "kms-a").MigrateBatchAsync(items, Ct);

        // A wrap and a verification of each record.
        Assert.Equal(4, _plain.Calls);
        await AssertReadableAsync(Encryptor("kms-c"), items, result);
    }

    /// <summary>
    /// Data already decrypted by a paused call. The caller never receives it, so it is taken from the state of the async method.
    /// </summary>
    private static ReadOnlyMemory<byte>[] FindDecrypted(Task<DecryptBatchResult> running)
    {
        static object?[] GetFields(object owner) =>
        [
            .. owner.GetType()
                .GetFields(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic)
                .Select(x => x.GetValue(owner)),
        ];

        // The locals are fields of the state, and those used in a lambda are fields of its closure.
        var state = running.GetType().GetField("StateMachine")!.GetValue(running)!;
        var locals = GetFields(state);
        var captured = locals.OfType<object>()
            .Where(static x => x.GetType().DeclaringType == typeof(EnvelopeEncryptor)).SelectMany(GetFields);
        var plaintexts = locals.Concat(captured).OfType<Dictionary<BatchEntry, SensitiveBuffer>>().Single();
        return [.. plaintexts.Values.Select(static x => x.Memory)];
    }

    private static byte[] Data(int index) => [.. Enumerable.Range(0, 100 + index).Select(x => (byte)(x + index))];

    private static byte[] Payload(ReadOnlyMemory<byte> envelope)
    {
        var bytes = envelope.ToArray();
        var layout = EnvelopeReader.Read(bytes);
        return [.. bytes[layout.Nonce], .. bytes[layout.Ciphertext], .. bytes[layout.Tag], .. bytes[layout.Commitment]];
    }

    private static EnvelopeBatchItem Corrupt(EnvelopeBatchItem item, Func<EnvelopeLayout, Range> field)
    {
        var envelope = item.Envelope.ToArray();
        envelope[field(EnvelopeReader.Read(envelope)).End.Value - 1] ^= 1;
        return item with { Envelope = envelope };
    }

    private static void AssertKeysCleared(RecordingProvider provider, int count)
    {
        Assert.Equal(count, provider.BatchKeys.Count);
        Assert.All(provider.BatchKeys, static x =>
        {
            Assert.False(x.HasValue);
            Assert.False(x.DangerousGetBuffer().ContainsAnyExcept((byte)0));
        });
    }

    private static Task Fail(CancellationToken cancellationToken) =>
        throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "disabled.", isTransient: true);

    private static async Task AssertReadableAsync(
        IEnvelopeEncryptor encryptor, EnvelopeBatchItem[] items, IReadOnlyList<MigrateItemResult> migrated, int[]? data = null)
    {
        for (var i = 0; i < items.Length; i++)
        {
            using var plaintext = await encryptor.DecryptAsync(migrated[i].Result!.Value.Envelope, items[i].Context, Ct);
            Assert.Equal(Data(data?[i] ?? i), plaintext.Span.ToArray());
        }
    }

    private async Task<EnvelopeBatchItem[]> EncryptAsync(string providerId, int count)
    {
        var encryptor = Encryptor(providerId);
        var items = new EnvelopeBatchItem[count];
        for (var i = 0; i < count; i++)
        {
            var context = EncryptionContext.Create(Guid.NewGuid(), TestKeyshift.Purpose, $"obj-{i}");
            items[i] = new EnvelopeBatchItem(await encryptor.EncryptAsync(Data(i), context, Ct), context);
        }

        return items;
    }

    private IEnvelopeEncryptor Encryptor(params string[] routes) =>
        Create(routes, _a, _b, _plain).GetRequiredService<IEnvelopeEncryptor>();

    private IEnvelopeMigrator Migrator(params string[] routes) =>
        Create(routes, _a, _b, _plain).GetRequiredService<IEnvelopeMigrator>();

    private ServiceProvider CreateForTenants(RecordingProvider write, RecordingProvider read)
    {
        var policy = new PolicyOptions
        {
            Purpose = TestKeyshift.Purpose,
            Tenants = new TenantOptions { Mode = TenantMode.KeyTemplate },
            Write = new RouteOptions { ProviderId = write.ProviderId, KeyId = "key-{tenant}" },
        };
        policy.Read.Add(new RouteOptions { ProviderId = read.ProviderId, KeyId = "key-{tenant}" });
        return Create(policy, new[] { write, read }.Distinct());
    }

    /// <summary>The first route is for writing, the rest are only for reading.</summary>
    private ServiceProvider Create(string[] routes, params IKeyWrappingProvider[] providers) =>
        Create(TestKeyshift.CreatePolicy(routes[0], routes[1..]), providers);

    private ServiceProvider Create(PolicyOptions policy, IEnumerable<IKeyWrappingProvider> providers)
    {
        _services.Add(TestKeyshift.CreateServices(providers, x => x.AddKeyshift(options => options.Policies.Add(policy))));
        return _services[^1];
    }
}
