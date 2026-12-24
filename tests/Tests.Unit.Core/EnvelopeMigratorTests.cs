using Levante.Keyshift.Format;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class EnvelopeMigratorTests : IDisposable
{
    private static readonly byte[] Plaintext = [.. Enumerable.Range(0, 300).Select(static x => (byte)x)];

    private readonly MigrationStand _stand = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _stand.Dispose();

    [Fact]
    [Trait("Acceptance", "T10")]
    public async Task Should_Rewrap_Once_When_Key_Is_Rotated()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.InnerA.RotateKey(TestKeyshift.Key);

        var first = await _stand.MigrateAsync(original, Ct);
        var second = await _stand.MigrateAsync(first.Envelope, Ct);

        Assert.Equal(MigrationAction.Rewrapped, first.Action);
        Assert.Equal((MigrationAction.Unchanged, first.Envelope), (second.Action, second.Envelope));
        AssertSamePayload(original, first.Envelope.ToArray());
        Assert.Equal(Plaintext, await _stand.ReadAsync(original, Ct));
        Assert.Equal(Plaintext, await _stand.ReadAsync(first.Envelope, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T11")]
    public async Task Should_Read_Migrated_Record_When_Source_Kms_Is_Down()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");

        var migrated = await _stand.MigrateAsync(original, Ct);
        _stand.KmsA.Before = Fail;

        Assert.Equal(MigrationAction.Rewrapped, migrated.Action);
        AssertSamePayload(original, migrated.Envelope.ToArray());
        Assert.Equal(Plaintext, await _stand.ReadAsync(migrated.Envelope, Ct));
        await Assert.ThrowsAsync<KeyProviderException>(() => _stand.ReadAsync(original, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T12")]
    public async Task Should_Read_Both_Generations_When_Write_Route_Is_Rolled_Back()
    {
        var first = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");
        var second = await _stand.EncryptAsync(Plaintext, Ct);
        var migrated = await _stand.MigrateAsync(first, Ct);
        var repeated = await _stand.MigrateAsync(migrated.Envelope, Ct);

        _stand.WriteTo("kms-a");
        var third = await _stand.EncryptAsync(Plaintext, Ct);
        var returned = await _stand.MigrateAsync(migrated.Envelope, Ct);

        Assert.Equal((MigrationAction.Unchanged, migrated.Envelope), (repeated.Action, repeated.Envelope));
        Assert.Equal(MigrationAction.Rewrapped, returned.Action);
        foreach (var envelope in new[] { first, second, migrated.Envelope, third, returned.Envelope })
        {
            Assert.Equal(Plaintext, await _stand.ReadAsync(envelope, Ct));
        }
    }

    /// <summary>The mistake the guide warns about: the new route was only in Write and disappeared with the rollback.</summary>
    [Fact]
    [Trait("Acceptance", "T12")]
    public async Task Should_Refuse_Migrated_Record_Until_Its_Route_Is_In_Read_When_Write_Route_Is_Rolled_Back()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");
        _stand.ReadAlsoFrom("kms-a");
        var migrated = await _stand.MigrateAsync(original, Ct);
        Assert.Equal(Plaintext, await _stand.ReadAsync(migrated.Envelope, Ct));

        _stand.WriteTo("kms-a");
        var calls = (_stand.KmsA.Calls, _stand.KmsB.Calls);
        var error = await Assert.ThrowsAsync<KeyshiftPolicyException>(() => _stand.ReadAsync(migrated.Envelope, Ct));

        // No implicit fallback: neither KMS is asked.
        Assert.Equal(KeyshiftErrorCode.PolicyViolation, error.Code);
        Assert.Equal(calls, (_stand.KmsA.Calls, _stand.KmsB.Calls));

        _stand.ReadAlsoFrom("kms-b");
        Assert.Equal(Plaintext, await _stand.ReadAsync(migrated.Envelope, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Keep_Concurrent_Update_When_Record_Changes_During_Migration()
    {
        byte[] updated = [7, 7, 7];
        var store = new CasStore(await _stand.EncryptAsync(Plaintext, Ct));
        _stand.WriteTo("kms-b");
        var concurrent = await _stand.EncryptAsync(updated, Ct);
        _stand.KmsB.Before = _ =>
        {
            // The application manages to update the record while the migration job waits for the KMS.
            _stand.KmsB.Before = null;
            Assert.True(store.TryReplace(1, concurrent));
            return Task.CompletedTask;
        };

        var attempts = await MigrateRecordAsync(store);

        Assert.Equal(2, attempts);
        Assert.Equal(updated, await _stand.ReadAsync(store.Read().Envelope, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T18")]
    public async Task Should_Keep_Old_Record_Readable_When_Process_Fails_Before_Save()
    {
        var store = new CasStore(await _stand.EncryptAsync(Plaintext, Ct));
        var original = store.Read();
        _stand.WriteTo("kms-b");

        // The wrap at the target was created, but the process exited before saving: the result is lost.
        _ = await _stand.MigrateAsync(original.Envelope, Ct);

        Assert.Equal(original, store.Read());
        Assert.Equal(Plaintext, await _stand.ReadAsync(store.Read().Envelope, Ct));
        Assert.Equal(1, await MigrateRecordAsync(store));
        Assert.Equal(Plaintext, await _stand.ReadAsync(store.Read().Envelope, Ct));
    }

    [Theory]
    [Trait("Acceptance", "T18")]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Not_Return_Envelope_When_Kms_Fails_During_Migration(bool isSourceFailing)
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        var copy = original.ToArray();
        _stand.WriteTo("kms-b");
        (isSourceFailing ? _stand.KmsA : _stand.KmsB).Before = Fail;

        await Assert.ThrowsAsync<KeyProviderException>(() => _stand.MigrateAsync(original, Ct));

        _stand.KmsA.Before = null;
        Assert.Equal(copy, original);
        Assert.Equal(Plaintext, await _stand.ReadAsync(original, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T04")]
    public async Task Should_Not_Transfer_Record_When_Payload_Is_Corrupted()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        original[EnvelopeReader.Read(original).Ciphertext.Start] ^= 1;
        _stand.WriteTo("kms-b");

        var error = await Assert.ThrowsAnyAsync<KeyshiftException>(() => _stand.MigrateAsync(original, Ct));

        Assert.Equal(KeyshiftErrorCode.AuthenticationFailed, error.Code);
        Assert.Equal(0, _stand.KmsB.Calls);
    }

    [Fact]
    public async Task Should_Not_Return_Envelope_When_Target_Returns_Wrapped_Key_That_Cannot_Be_Unwrapped()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");
        _stand.KmsB.ChangeWrapped = static wrapped => [.. wrapped[..^1], (byte)(wrapped[^1] ^ 1)];

        await AssertRejectedAsync(_stand, original);
    }

    [Fact]
    public async Task Should_Not_Return_Envelope_When_Target_Returns_Wrapped_Key_Of_Another_Record()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");
        var foreign = GetWrappedKey(await _stand.EncryptAsync(Plaintext, Ct));
        _stand.KmsB.ChangeWrapped = _ => foreign;

        await AssertRejectedAsync(_stand, original);
    }

    [Fact]
    public async Task Should_Not_Return_Envelope_When_Rotation_Returns_Wrapped_Key_Of_Another_Record()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        var foreign = GetWrappedKey(await _stand.EncryptAsync(Plaintext, Ct));
        _stand.InnerA.RotateKey(TestKeyshift.Key);
        _stand.KmsA.ChangeWrapped = _ => foreign;

        await AssertRejectedAsync(_stand, original);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(EnvelopeFormat.MaxWrappedKeySize + 1)]
    public async Task Should_Not_Return_Envelope_When_Rotation_Returns_Wrapped_Key_Of_Invalid_Size(int size)
    {
        // Without a binding the new wrapped key is not unwrapped, so nothing else would notice the mistake.
        using var stand = new MigrationStand(ProviderCapabilities.Rewrap);
        var original = await stand.EncryptAsync(Plaintext, Ct);
        stand.InnerA.RotateKey(TestKeyshift.Key);
        stand.KmsA.ChangeWrapped = _ => new byte[size];

        await AssertRejectedAsync(stand, original);
    }

    [Fact]
    public async Task Should_Not_Return_Envelope_When_New_Key_Cannot_Be_Read_By_Migration_Role()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");
        _stand.KmsB.BeforeUnwrap = static () => throw new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "no permission.");

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => _stand.MigrateAsync(original, Ct));

        Assert.Equal(KeyshiftErrorCode.KeyUnavailable, error.Code);
    }

    [Fact]
    public async Task Should_Clear_Data_Key_When_New_Wrapped_Key_Is_Verified()
    {
        var original = await _stand.EncryptAsync(Plaintext, Ct);
        _stand.WriteTo("kms-b");

        _ = await _stand.MigrateAsync(original, Ct);

        Assert.Equal(1, _stand.KmsB.Unwraps);
        Assert.False(_stand.KmsB.LastKey!.HasValue);
    }

    /// <summary>Such a KMS rewraps on its side, and the migration role may have no permission to unwrap.</summary>
    [Fact]
    public async Task Should_Not_Unwrap_Data_Key_When_Provider_Rotates_Without_Context_Binding()
    {
        using var stand = new MigrationStand(ProviderCapabilities.Rewrap);
        var original = await stand.EncryptAsync(Plaintext, Ct);
        stand.InnerA.RotateKey(TestKeyshift.Key);

        var migrated = await stand.MigrateAsync(original, Ct);

        Assert.Equal(MigrationAction.Rewrapped, migrated.Action);
        Assert.Equal(0, stand.KmsA.Unwraps);
        Assert.Equal(Plaintext, await stand.ReadAsync(migrated.Envelope, Ct));
    }

    private static byte[] GetWrappedKey(byte[] envelope) => envelope[EnvelopeReader.Read(envelope).WrappedKey];

    private static async Task AssertRejectedAsync(MigrationStand stand, byte[] original)
    {
        var error = await Assert.ThrowsAsync<KeyProviderException>(() => stand.MigrateAsync(original, Ct));

        Assert.Equal((KeyshiftErrorCode.ProviderRejected, false), (error.Code, error.IsTransient));
        Assert.Equal(Plaintext, await stand.ReadAsync(original, Ct));
    }

    private static Task Fail(CancellationToken cancellationToken) =>
        throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "disabled.");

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

    /// <summary>Migration job loop from the guide: read, migrate, write conditionally, retry on conflict.</summary>
    private async Task<int> MigrateRecordAsync(CasStore store)
    {
        for (var attempt = 1; ; attempt++)
        {
            var record = store.Read();
            var result = await _stand.MigrateAsync(record.Envelope, Ct);
            if (result.Action == MigrationAction.Unchanged || store.TryReplace(record.Revision, result.Envelope))
            {
                return attempt;
            }
        }
    }

    /// <summary>Single-record store with conditional replacement by revision.</summary>
    private sealed class CasStore(ReadOnlyMemory<byte> envelope)
    {
        private Record _record = new(1, envelope);

        public Record Read() => _record;

        public bool TryReplace(int revision, ReadOnlyMemory<byte> envelope)
        {
            if (_record.Revision != revision)
            {
                return false;
            }

            _record = new Record(revision + 1, envelope);
            return true;
        }
    }

    private sealed record Record(int Revision, ReadOnlyMemory<byte> Envelope);
}
