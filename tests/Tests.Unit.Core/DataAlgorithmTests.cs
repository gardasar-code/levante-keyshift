using Levante.Keyshift.Crypto;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core;

/// <summary>Two data algorithms side by side, and moving records from one to the other.</summary>
public sealed class DataAlgorithmTests : IDisposable
{
    private const int Aes = EnvelopeFormat.Aes256Gcm;
    private const int ChaCha = EnvelopeFormat.ChaCha20Poly1305;

    private static readonly byte[] Plaintext = [.. Enumerable.Range(0, 300).Select(static x => (byte)x)];

    private RecordingProvider _a = new(new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key));
    private readonly RecordingProvider _b = new(new InMemoryKeyWrappingProvider("kms-b").AddKey(TestKeyshift.Key));
    private readonly List<ServiceProvider> _services = [];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static EncryptionContext Context => TestKeyshift.Context;

    public void Dispose() => _services.ForEach(static x => x.Dispose());

    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(100_000)]
    public async Task Should_Read_Back_Record_When_It_Is_Written_With_ChaCha20(int size)
    {
        var sdk = Create(("kms-a", ChaCha));
        var plaintext = new byte[size];
        Random.Shared.NextBytes(plaintext);

        var envelope = await sdk.Encryptor.EncryptAsync(plaintext, Context, Ct);

        Assert.Equal(ChaCha, EnvelopeReader.Read(envelope).AlgorithmId);
        Assert.Equal(plaintext, await ReadAsync(sdk, envelope));
    }

    [Fact]
    public async Task Should_Refuse_Record_When_Any_Protected_Field_Is_Changed()
    {
        var sdk = Create(("kms-a", ChaCha));
        var valid = await sdk.Encryptor.EncryptAsync(Plaintext, Context, Ct);
        var layout = EnvelopeReader.Read(valid);

        foreach (var field in new[] { layout.Nonce, layout.Ciphertext, layout.Tag, layout.Commitment })
        {
            byte[] changed = [.. valid];
            changed[field.Start.Value] ^= 1;
            await Assert.ThrowsAsync<EnvelopeAuthenticationException>(() => ReadAsync(sdk, changed));
        }
    }

    /// <summary>
    /// The number is not secret and can be changed in storage. With a binding the KMS refuses first, without it the commitment does.
    /// </summary>
    [Theory]
    [InlineData(ChaCha, Aes, true, KeyshiftErrorCode.ProviderRejected)]
    [InlineData(Aes, ChaCha, true, KeyshiftErrorCode.ProviderRejected)]
    [InlineData(ChaCha, Aes, false, KeyshiftErrorCode.AuthenticationFailed)]
    [InlineData(Aes, ChaCha, false, KeyshiftErrorCode.AuthenticationFailed)]
    public async Task Should_Refuse_Record_When_Its_Algorithm_Number_Is_Replaced(
        int from, int to, bool hasBinding, KeyshiftErrorCode expected)
    {
        if (!hasBinding)
        {
            _a = new RecordingProvider(_a) { Capabilities = ProviderCapabilities.None };
        }

        var sdk = Create(("kms-a", from), ("kms-a", to));
        var envelope = await sdk.Encryptor.EncryptAsync(Plaintext, Context, Ct);
        Assert.Equal((2 << 3, from), (envelope[6], envelope[7]));

        envelope[7] = (byte)to;

        var read = await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync(sdk, envelope));
        var moved = await Assert.ThrowsAnyAsync<KeyshiftException>(() => sdk.Migrator.MigrateAsync(envelope, Context, Ct));
        Assert.Equal((expected, expected), (read.Code, moved.Code));
    }

    [Fact]
    public async Task Should_Refuse_Before_Kms_When_Algorithm_Is_Not_In_Policy()
    {
        var envelope = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        var calls = _a.Calls;

        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => ReadAsync(Create(("kms-a", ChaCha)), envelope));

        Assert.Equal(calls, _a.Calls);
    }

    [Theory]
    [InlineData(Aes, ChaCha, "kms-a")]
    [InlineData(Aes, ChaCha, "kms-b")]
    [InlineData(ChaCha, Aes, "kms-b")]
    public async Task Should_Reencrypt_Record_When_Write_Route_Uses_Another_Algorithm(int from, int to, string target)
    {
        var original = await Create(("kms-a", from)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        byte[] copy = [.. original];
        var sdk = Create((target, to), ("kms-a", from));

        var moved = await sdk.Migrator.MigrateAsync(original, Context, Ct);
        var repeated = await sdk.Migrator.MigrateAsync(moved.Envelope, Context, Ct);

        Assert.Equal((MigrationAction.Reencrypted, MigrationAction.Unchanged), (moved.Action, repeated.Action));
        var (before, after) = (EnvelopeReader.Read(original), EnvelopeReader.Read(moved.Envelope.Span));
        Assert.Equal((from, to), (before.AlgorithmId, after.AlgorithmId));
        Assert.NotEqual(original[before.Nonce], moved.Envelope[after.Nonce].ToArray());
        Assert.NotEqual(original[before.Commitment], moved.Envelope[after.Commitment].ToArray());
        Assert.Equal(copy, original);
        Assert.Equal(Plaintext, await ReadAsync(sdk, original));
        Assert.Equal(Plaintext, await ReadAsync(Create((target, to)), moved.Envelope));
        Assert.False(_a.LastKey!.HasValue);
        Assert.False((target == "kms-a" ? _a : _b).LastKey!.HasValue);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Use_New_Data_Key_When_Record_Is_Reencrypted(bool isBatch)
    {
        var original = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        var migrator = Create(("kms-b", ChaCha), ("kms-a", Aes)).Migrator;

        var moved = isBatch
            ? (await migrator.MigrateBatchAsync([new EnvelopeBatchItem(original, Context)], Ct))[0].Result!.Value
            : await migrator.MigrateAsync(original, Context, Ct);

        Assert.Equal(MigrationAction.Reencrypted, moved.Action);
        Assert.NotEqual(await UnwrapAsync(_a, original), await UnwrapAsync(_b, moved.Envelope));
    }

    [Fact]
    public async Task Should_Not_Reencrypt_Record_When_Its_Data_Is_Damaged()
    {
        var original = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        original[EnvelopeReader.Read(original).Ciphertext.Start.Value] ^= 1;

        await Assert.ThrowsAsync<EnvelopeAuthenticationException>(
            () => Create(("kms-b", ChaCha), ("kms-a", Aes)).Migrator.MigrateAsync(original, Context, Ct));

        Assert.Equal(0, _b.Calls);
    }

    [Fact]
    public async Task Should_Not_Return_Reencrypted_Record_When_Target_Returns_Foreign_Wrapped_Key()
    {
        var original = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        var sdk = Create(("kms-b", ChaCha), ("kms-a", Aes));
        var other = await sdk.Encryptor.EncryptAsync(Plaintext, Context, Ct);
        _b.ChangeWrapped = _ => other[EnvelopeReader.Read(other).WrappedKey];
        _b.ChangeWrappedBatch = x => [new WrapBatchResult(other.AsMemory(EnvelopeReader.Read(other).WrappedKey))];

        var single = await Assert.ThrowsAsync<KeyProviderException>(() => sdk.Migrator.MigrateAsync(original, Context, Ct));
        var batch = await sdk.Migrator.MigrateBatchAsync([new EnvelopeBatchItem(original, Context)], Ct);

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, single.Code);
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, batch[0].Error?.Code);
    }

    [Fact]
    public async Task Should_Reencrypt_Move_And_Skip_In_One_Batch()
    {
        var sdk = Create(("kms-b", ChaCha), ("kms-a", Aes), ("kms-a", ChaCha));
        var old = Create(("kms-a", Aes));
        var damaged = await old.Encryptor.EncryptAsync(Plaintext, Context, Ct);
        damaged[^40] ^= 1;
        EnvelopeBatchItem[] items =
        [
            new(await old.Encryptor.EncryptAsync(Plaintext, Context, Ct), Context),
            new(damaged, Context),
            new(await old.Encryptor.EncryptAsync(Plaintext.AsMemory(0, 5), Context, Ct), Context),
            new(await Create(("kms-a", ChaCha)).Encryptor.EncryptAsync(Plaintext, Context, Ct), Context),
            new(await sdk.Encryptor.EncryptAsync(Plaintext, Context, Ct), Context),
        ];

        var result = await sdk.Migrator.MigrateBatchAsync(items, Ct);

        Assert.Equal(
            [MigrationAction.Reencrypted, null, MigrationAction.Reencrypted, MigrationAction.Rewrapped, MigrationAction.Unchanged],
            result.Select(static x => x.Result?.Action));
        Assert.Equal(KeyshiftErrorCode.AuthenticationFailed, result[1].Error?.Code);

        // One unwrap at the source, a wrap and a verification at the target for each pair of routes.
        Assert.Equal([3, 1], _a.Batches);
        Assert.Equal([2, 2, 1, 1], _b.Batches);
        Assert.All(_a.BatchKeys.Concat(_b.BatchKeys), static x => Assert.False(x.HasValue));
        var reader = Create(("kms-b", ChaCha));
        foreach (var (index, expected) in new[] { (0, Plaintext), (2, Plaintext[..5]), (3, Plaintext), (4, Plaintext) })
        {
            Assert.Equal(expected, await ReadAsync(reader, result[index].Result!.Value.Envelope));
        }
    }

    [Fact]
    public async Task Should_Zero_New_Keys_When_Target_Fails_During_Reencryption()
    {
        var original = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        _b.Before = static _ => throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "disabled.");
        var sdk = Create(("kms-b", ChaCha), ("kms-a", Aes));

        await Assert.ThrowsAsync<KeyProviderException>(() => sdk.Migrator.MigrateAsync(original, Context, Ct));
        Assert.False(_b.LastKey!.HasValue);
        var batch = await sdk.Migrator.MigrateBatchAsync([new EnvelopeBatchItem(original, Context)], Ct);

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, batch[0].Error?.Code);
        Assert.All(_b.BatchKeys, static x => Assert.False(x.HasValue));
        Assert.Equal(Plaintext, await ReadAsync(sdk, original));
    }

    [Theory]
    [InlineData(1)]
    [InlineData(2)]
    public async Task Should_Zero_Keys_When_Reencryption_Is_Canceled(int step)
    {
        var original = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        var sdk = Create(("kms-b", ChaCha), ("kms-a", Aes));
        foreach (var isBatch in new[] { false, true })
        {
            using var source = new CancellationTokenSource();
            var calls = 0;
            _b.Before = ct =>
            {
                if (++calls == step)
                {
                    source.Cancel();
                    ct.ThrowIfCancellationRequested();
                }

                return Task.CompletedTask;
            };

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => isBatch
                ? sdk.Migrator.MigrateBatchAsync([new EnvelopeBatchItem(original, Context)], source.Token)
                : sdk.Migrator.MigrateAsync(original, Context, source.Token));

            Assert.Equal(step, calls);
            Assert.False(_a.LastKey!.HasValue);
            Assert.False(_b.LastKey!.HasValue);
            Assert.All(_a.BatchKeys.Concat(_b.BatchKeys), static x => Assert.False(x.HasValue));
        }
    }

    /// <summary>Single migration and batches use the same entry, so this covers both.</summary>
    [Theory]
    [InlineData("finish")]
    [InlineData("fail")]
    [InlineData("dispose")]
    public async Task Should_Zero_Plaintext_When_Reencryption_Ends(string end)
    {
        var original = await Create(("kms-a", Aes)).Encryptor.EncryptAsync(Plaintext, Context, Ct);
        using var entry = new BatchEntry(new EnvelopeBatchItem(original, Context));
        entry.Prepare(PolicySnapshot.TryCreate(CreateOptions([("kms-b", ChaCha), ("kms-a", Aes)]), [_a, _b], out _)!);
        entry.Key = await ProviderCalls.UnwrapAsync(entry.Source!, entry.WrappedKey, entry.AssociatedData, Ct);
        entry.StartReencryption();
        var memory = entry.Plaintext!.Memory;
        Assert.Equal(Plaintext, memory.ToArray());

        switch (end)
        {
            case "finish":
                entry.NewWrappedKey = new byte[40];
                entry.FinishReencryption();
                break;
            case "fail":
                entry.Fail(new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "disabled."));
                break;
            default:
                entry.Dispose();
                break;
        }

        Assert.All(memory.ToArray(), static x => Assert.Equal(0, x));
        Assert.False(entry.Key.HasValue);
    }

    private static async Task<byte[]> ReadAsync(Sdk sdk, ReadOnlyMemory<byte> envelope)
    {
        using var plaintext = await sdk.Encryptor.DecryptAsync(envelope, Context, Ct);
        return plaintext.Span.ToArray();
    }

    private static async Task<byte[]> UnwrapAsync(IKeyWrappingProvider provider, ReadOnlyMemory<byte> envelope)
    {
        var layout = EnvelopeReader.Read(envelope.Span);
        var binding = AssociatedData.Create(Context, layout.AlgorithmId).ComputeBinding();
        using var key = SecretKey.CreateEmpty();
        await provider.UnwrapAsync(envelope[layout.WrappedKey], key, new WrapContext(TestKeyshift.Key, binding), Ct);
        return key.DangerousGetBuffer().ToArray();
    }

    /// <summary>The first route is for writing, the rest are only for reading.</summary>
    private Sdk Create(params (string ProviderId, int AlgorithmId)[] routes)
    {
        var policy = CreateOptions(routes).Policies[0];
        var services = TestKeyshift.CreateServices([_a, _b], x => x.AddKeyshift(options => options.Policies.Add(policy)));
        _services.Add(services);
        return new Sdk(services.GetRequiredService<IEnvelopeEncryptor>(), services.GetRequiredService<IEnvelopeMigrator>());
    }

    private static KeyshiftOptions CreateOptions((string ProviderId, int AlgorithmId)[] routes)
    {
        var policy = new PolicyOptions { Purpose = TestKeyshift.Purpose, Write = CreateRoute(routes[0]) };
        foreach (var route in routes.Skip(1))
        {
            policy.Read.Add(CreateRoute(route));
        }

        return new KeyshiftOptions { Policies = { policy } };
    }

    private static RouteOptions CreateRoute((string ProviderId, int AlgorithmId) route) =>
        new() { ProviderId = route.ProviderId, KeyId = TestKeyshift.Key, AlgorithmId = route.AlgorithmId };

    private sealed record Sdk(IEnvelopeEncryptor Encryptor, IEnvelopeMigrator Migrator);
}
