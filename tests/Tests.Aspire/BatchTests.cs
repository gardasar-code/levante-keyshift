using Levante.Keyshift.Format;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Batches with failed records on the real servers: their status and items differ from a successful response.</summary>
public sealed class BatchTests(StandFixture stand)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("vault", "openbao", true)]
    [InlineData("openbao", "vault", true)]
    [InlineData("vault", "openbao", false)]
    [InlineData("openbao", "vault", false)]
    public async Task Should_Read_And_Move_Good_Records_When_Some_Fail(string source, string target, bool contextBinding)
    {
        using var a = await TransitRole.CreateAsync(stand, source, Ct, contextBinding);
        using var b = await TransitRole.CreateAsync(stand, target, Ct, contextBinding);
        await using var writer = new KeyshiftHost(("kms-a", a.Configure));
        await using var worker = new KeyshiftHost(("kms-b", b.Configure), ("kms-a", a.Configure));
        var items = await EncryptAsync(writer, 128);
        items[3] = DamageWrappedKey(items[3]);
        items[100] = items[100] with { Context = items[101].Context };

        using var read = await writer.Encryptor.DecryptBatchAsync(items, Ct);
        var moved = await worker.Migrator.MigrateBatchAsync(items, Ct);
        using var afterMove = await worker.Encryptor.DecryptBatchAsync(
            [.. moved.Select((x, i) => items[i] with { Envelope = x.Result?.Envelope ?? items[i].Envelope })], Ct);

        Assert.All(Enumerable.Range(0, items.Length), i =>
        {
            var isGood = i is not (3 or 100);
            Assert.Equal((isGood, isGood, isGood), (read[i].IsSuccess, moved[i].IsSuccess, afterMove[i].IsSuccess));
            if (isGood)
            {
                Assert.Equal(MigrationAction.Rewrapped, moved[i].Result!.Value.Action);
                Assert.Equal(Data(i), read[i].Plaintext!.Span.ToArray());
                Assert.Equal(Data(i), afterMove[i].Plaintext!.Span.ToArray());
            }
        });

        // A foreign context is refused by the KMS when the key is bound, otherwise by the core.
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, read[3].Error!.Code);
        Assert.Equal(
            contextBinding ? KeyshiftErrorCode.ProviderRejected : KeyshiftErrorCode.AuthenticationFailed, read[100].Error!.Code);
    }

    [Theory]
    [InlineData("vault", true)]
    [InlineData("openbao", true)]
    [InlineData("vault", false)]
    [InlineData("openbao", false)]
    public async Task Should_Encrypt_Batch_That_Single_And_Batch_Reads_Accept(string server, bool contextBinding)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct, contextBinding);
        await using var host = new KeyshiftHost(("kms", role.Configure));
        EncryptBatchItem[] items = [.. Enumerable.Range(0, 128).Select(static i => new EncryptBatchItem(
            Data(i), EncryptionContext.Create(Guid.NewGuid(), KeyshiftHost.Context.Purpose, $"profile-{i}")))];

        var written = await host.Encryptor.EncryptBatchAsync(items, Ct);
        await role.SetOperationsAsync(Ct, "decrypt");
        var forbidden = await host.Encryptor.EncryptBatchAsync(items, Ct);
        using var read = await host.Encryptor.DecryptBatchAsync(
            [.. written.Select((x, i) => new EnvelopeBatchItem(x.Envelope!.Value, items[i].Context))], Ct);
        using var single = await host.Encryptor.DecryptAsync(written[127].Envelope!.Value, items[127].Context, Ct);

        Assert.All(read, static (x, i) => Assert.Equal(Data(i), x.Plaintext!.Span.ToArray()));
        Assert.Equal(Data(127), single.Span.ToArray());
        Assert.All(forbidden, static x => Assert.Equal(KeyshiftErrorCode.KeyUnavailable, x.Error?.Code));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Report_Every_Record_When_All_Fail_Or_Key_Is_Unavailable(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(("kms", role.Configure));
        var items = await EncryptAsync(host, 2);

        using var damaged = await host.Encryptor.DecryptBatchAsync(Array.ConvertAll(items, DamageWrappedKey), Ct);
        await role.SetOperationsAsync(Ct, "encrypt");
        using var forbidden = await host.Encryptor.DecryptBatchAsync(items, Ct);

        Assert.All(damaged, static x => Assert.Equal(KeyshiftErrorCode.ProviderRejected, x.Error?.Code));
        Assert.All(forbidden, static x => Assert.Equal(KeyshiftErrorCode.KeyUnavailable, x.Error?.Code));
    }

    private static byte[] Data(int index) => [.. Enumerable.Range(index, 50).Select(static x => (byte)x)];

    private static EnvelopeBatchItem DamageWrappedKey(EnvelopeBatchItem item)
    {
        // The fifth character from the end: the last ones may hold unused bits of Base64.
        var envelope = item.Envelope.ToArray();
        var position = EnvelopeReader.Read(envelope).WrappedKey.End.Value - 5;
        envelope[position] = envelope[position] == (byte)'A' ? (byte)'B' : (byte)'A';
        return item with { Envelope = envelope };
    }

    private static async Task<EnvelopeBatchItem[]> EncryptAsync(KeyshiftHost host, int count)
    {
        var items = new EnvelopeBatchItem[count];
        await Parallel.ForAsync(0, count, Ct, async (i, ct) =>
        {
            var context = EncryptionContext.Create(Guid.NewGuid(), KeyshiftHost.Context.Purpose, $"profile-{i}");
            items[i] = new EnvelopeBatchItem(await host.Encryptor.EncryptAsync(Data(i), context, ct), context);
        });
        return items;
    }
}
