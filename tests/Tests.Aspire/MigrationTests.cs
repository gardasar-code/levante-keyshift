using Levante.Keyshift.Format;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Aspire;

public sealed class MigrationTests(StandFixture stand)
{
    private static readonly byte[] Plaintext = [.. Enumerable.Range(0, 1000).Select(static x => (byte)x)];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [Trait("Acceptance", "T10")]
    [InlineData("vault", true)]
    [InlineData("vault", false)]
    [InlineData("openbao", true)]
    [InlineData("openbao", false)]
    public async Task Should_Move_Wrapped_Key_To_New_Version_When_Key_Is_Rotated(string server, bool contextBinding)
    {
        // A key without binding does not need decrypt for migration: the server itself updates the wrap.
        string[] operations = contextBinding ? ["encrypt", "decrypt"] : ["encrypt", "rewrap"];
        using var role = await TransitRole.CreateAsync(stand, server, Ct, contextBinding, operations: operations);
        await using var worker = new KeyshiftHost(("kms", role.ConfigureForMigration));
        var original = await worker.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        var before = await worker.Migrator.MigrateAsync(original, KeyshiftHost.Context, Ct);
        await role.Admin.RotateKeyAsync(role.KeyName, Ct);
        var after = await worker.Migrator.MigrateAsync(original, KeyshiftHost.Context, Ct);
        await role.SetOperationsAsync(Ct, "decrypt");

        Assert.Equal((MigrationAction.Unchanged, MigrationAction.Rewrapped), (before.Action, after.Action));
        AssertSamePayload(original, after.Envelope.ToArray());
        Assert.Equal(Plaintext, await worker.ReadAsync(original, Ct));
        Assert.Equal(Plaintext, await worker.ReadAsync(after.Envelope, Ct));

        // After the first version is revoked, only the migrated record can be read.
        await role.Admin.SetMinDecryptionVersionAsync(role.KeyName, 2, Ct);
        await Assert.ThrowsAsync<KeyProviderException>(() => worker.ReadAsync(original, Ct));
        Assert.Equal(Plaintext, await worker.ReadAsync(after.Envelope, Ct));
    }

    [Theory]
    [Trait("Acceptance", "T11")]
    [InlineData("vault", "openbao")]
    [InlineData("openbao", "vault")]
    public async Task Should_Read_Without_Source_Kms_When_Record_Is_Migrated(string source, string target)
    {
        using var a = await TransitRole.CreateAsync(stand, source, Ct);
        using var b = await TransitRole.CreateAsync(stand, target, Ct, keyName: a.KeyName);
        await using var writer = new KeyshiftHost(("kms-a", a.Configure));
        var original = await writer.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        // The key name is the same, but B cannot unwrap A's wrap, even if declared under A's name.
        await using var impostor = new KeyshiftHost(("kms-a", b.Configure));
        var rejected = await Assert.ThrowsAsync<KeyProviderException>(() => impostor.ReadAsync(original, Ct));
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, rejected.Code);

        await using var worker = new KeyshiftHost(("kms-b", b.Configure), ("kms-a", a.Configure));
        var migrated = await worker.Migrator.MigrateAsync(original, KeyshiftHost.Context, Ct);
        Assert.Equal(MigrationAction.Rewrapped, migrated.Action);
        AssertSamePayload(original, migrated.Envelope.ToArray());

        // A is disabled: its address is unavailable to a new SDK instance.
        await using var reader = new KeyshiftHost(
            ("kms-b", b.Configure),
            ("kms-a", options =>
            {
                a.Configure(options);
                options.Address = new Uri("https://127.0.0.1:1");
            }
        ));
        Assert.Equal(Plaintext, await reader.ReadAsync(migrated.Envelope, Ct));
        await Assert.ThrowsAsync<KeyProviderException>(() => reader.ReadAsync(original, Ct));
    }

    [Theory]
    [InlineData("vault", true)]
    [InlineData("vault", false)]
    [InlineData("openbao", true)]
    [InlineData("openbao", false)]
    public async Task Should_Select_Only_Old_Records_When_Key_Is_Rotated(string server, bool contextBinding)
    {
        using var role = await TransitRole.CreateAsync(
            stand, server, Ct, contextBinding, operations: ["encrypt", contextBinding ? "decrypt" : "rewrap"]);
        await using var host = new KeyshiftHost(("kms", role.ConfigureForMigration));
        byte[][] records =
        [
            await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct),
            await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct),
        ];
        Assert.Equal([1, 1], records.Select(ReadVersion));

        await role.Admin.RotateKeyAsync(role.KeyName, Ct);
        records = [.. records, await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct)];
        var latest = await role.Admin.GetLatestKeyVersionAsync(role.KeyName, Ct);
        Assert.Equal(2, latest);
        Assert.Equal([1, 1, 2], records.Select(ReadVersion));

        for (var i = 0; i < records.Length; i++)
        {
            if (ReadVersion(records[i]) < latest)
            {
                var result = await host.Migrator.MigrateAsync(records[i], KeyshiftHost.Context, Ct);
                Assert.Equal(MigrationAction.Rewrapped, result.Action);
                records[i] = result.Envelope.ToArray();
            }
        }

        // The full pass confirms what the versions have shown.
        Assert.Equal([2, 2, 2], records.Select(ReadVersion));
        foreach (var record in records)
        {
            Assert.Equal(MigrationAction.Unchanged, (await host.Migrator.MigrateAsync(record, KeyshiftHost.Context, Ct)).Action);
        }
    }

    [Theory]
    [InlineData("vault", true)]
    [InlineData("vault", false)]
    [InlineData("openbao", true)]
    [InlineData("openbao", false)]
    public async Task Should_Find_Record_Only_In_Full_Pass_When_Its_Version_Is_Forged(string server, bool contextBinding)
    {
        using var role = await TransitRole.CreateAsync(
            stand, server, Ct, contextBinding, operations: ["encrypt", contextBinding ? "decrypt" : "rewrap"]);
        await using var host = new KeyshiftHost(("kms", role.ConfigureForMigration));
        var record = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);
        await role.Admin.RotateKeyAsync(role.KeyName, Ct);

        record[record.AsSpan().IndexOf("vault:v1:"u8) + "vault:v".Length] = (byte)'2';

        // The selection would skip the record as an up-to-date one.
        Assert.Equal(await role.Admin.GetLatestKeyVersionAsync(role.KeyName, Ct), ReadVersion(record));
        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => host.Migrator.MigrateAsync(record, KeyshiftHost.Context, Ct));
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
    }

    private static int ReadVersion(byte[] envelope)
    {
        Assert.True(VaultTransitCiphertext.TryReadUnverifiedKeyVersion(
            EnvelopeFormat.ReadUnverifiedWrappedKey(envelope), out var version));
        return version;
    }

    private static void AssertSamePayload(byte[] expected, byte[] actual)
    {
        var before = EnvelopeReader.Read(expected);
        var after = EnvelopeReader.Read(actual);
        Assert.Equal(expected[before.Nonce], actual[after.Nonce]);
        Assert.Equal(expected[before.Ciphertext], actual[after.Ciphertext]);
        Assert.Equal(expected[before.Tag], actual[after.Tag]);
        Assert.Equal(expected[before.Commitment], actual[after.Commitment]);
        Assert.NotEqual(expected[before.WrappedKey], actual[after.WrappedKey]);
    }
}
