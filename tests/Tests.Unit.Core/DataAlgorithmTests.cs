using Levante.Keyshift.Format;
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

    private readonly RecordingProvider _a = new(new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key));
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

    /// <summary>The number is not secret and can be changed in storage, so another cipher must not be tried with this key.</summary>
    [Fact]
    public async Task Should_Refuse_Record_When_Its_Algorithm_Number_Is_Replaced()
    {
        var sdk = Create(("kms-a", ChaCha), ("kms-a", Aes));
        var envelope = await sdk.Encryptor.EncryptAsync(Plaintext, Context, Ct);
        Assert.Equal((2 << 3, ChaCha), (envelope[6], envelope[7]));

        envelope[7] = Aes;

        // The KMS refuses first: the number is a part of the binding of the wrapped key.
        var error = await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync(sdk, envelope));
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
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

    private static async Task<byte[]> ReadAsync(Sdk sdk, ReadOnlyMemory<byte> envelope)
    {
        using var plaintext = await sdk.Encryptor.DecryptAsync(envelope, Context, Ct);
        return plaintext.Span.ToArray();
    }

    /// <summary>The first route is for writing, the rest are only for reading.</summary>
    private Sdk Create(params (string ProviderId, int AlgorithmId)[] routes)
    {
        var policy = new PolicyOptions { Purpose = TestKeyshift.Purpose, Write = CreateRoute(routes[0]) };
        foreach (var route in routes.Skip(1))
        {
            policy.Read.Add(CreateRoute(route));
        }

        var services = new ServiceCollection()
            .AddSingleton<IKeyWrappingProvider>(_a)
            .AddSingleton<IKeyWrappingProvider>(_b)
            .AddKeyshift(x => x.Policies.Add(policy))
            .BuildServiceProvider();
        _services.Add(services);
        return new Sdk(services.GetRequiredService<IEnvelopeEncryptor>(), services.GetRequiredService<IEnvelopeMigrator>());
    }

    private static RouteOptions CreateRoute((string ProviderId, int AlgorithmId) route) =>
        new() { ProviderId = route.ProviderId, KeyId = TestKeyshift.Key, AlgorithmId = route.AlgorithmId };

    private sealed record Sdk(IEnvelopeEncryptor Encryptor, IEnvelopeMigrator Migrator);
}
