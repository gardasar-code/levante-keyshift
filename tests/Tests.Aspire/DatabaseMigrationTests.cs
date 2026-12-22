using System.Data;
using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Migration between two real servers with records in PostgreSQL.</summary>
public sealed class DatabaseMigrationTests(StandFixture stand) : IAsyncLifetime
{
    private static readonly byte[] Original = [1, 2, 3];
    private static readonly byte[] Updated = [7, 7, 7];

    private TransitRole _source = null!;
    private TransitRole _target = null!;
    private KeyshiftHost _writer = null!;
    private KeyshiftHost _worker = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _source = await TransitRole.CreateAsync(stand, "vault", Ct);
        _target = await TransitRole.CreateAsync(stand, "openbao", Ct);
        _writer = new KeyshiftHost(("kms-a", _source.Configure), ("kms-b", _target.Configure));
        _worker = new KeyshiftHost(("kms-b", _target.Configure), ("kms-a", _source.Configure));
    }

    public async ValueTask DisposeAsync()
    {
        await _worker.DisposeAsync();
        await _writer.DisposeAsync();
        _target.Dispose();
        _source.Dispose();
    }

    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Keep_Update_When_It_Is_Committed_During_Migration()
    {
        var id = await AddAsync();
        var record = await ReadRecordAsync(id);
        var migrated = await MigrateAsync(record);
        Assert.True(await RecordStore.TryReplaceAsync(stand.Database, id, record.Revision, await EncryptAsync(Updated), Ct));

        Assert.False(await RecordStore.TryReplaceAsync(stand.Database, id, record.Revision, migrated.Envelope, Ct));

        await RunJobAsync(id);
        Assert.Equal(Updated, await ReadAsync(id));
        await AssertMigratedAsync(id);
    }

    /// <summary>The replacement waits for the row lock and only then compares the revision.</summary>
    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Keep_Update_When_Its_Transaction_Commits_After_Replacement_Starts()
    {
        var id = await AddAsync();
        var record = await ReadRecordAsync(id);
        var migrated = await MigrateAsync(record);

        var isReplaced = await ReplaceDuringUpdateAsync(id, record, migrated, static x => x.CommitAsync(Ct));

        Assert.False(isReplaced);
        Assert.Equal(Updated, await ReadAsync(id));
    }

    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Save_Migrated_Record_When_Concurrent_Update_Is_Rolled_Back()
    {
        var id = await AddAsync();
        var record = await ReadRecordAsync(id);
        var migrated = await MigrateAsync(record);

        var isReplaced = await ReplaceDuringUpdateAsync(id, record, migrated, static x => x.RollbackAsync(Ct));

        Assert.True(isReplaced);
        Assert.Equal(Original, await ReadAsync(id));
        await AssertMigratedAsync(id);
    }

    /// <summary>At this level a conflict is an error and not zero updated rows. The job must retry on it as well.</summary>
    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Keep_Update_When_Job_Runs_At_Repeatable_Read()
    {
        var id = await AddAsync();
        await using var connection = await stand.Database.OpenConnectionAsync(Ct);
        await using var transaction = await connection.BeginTransactionAsync(IsolationLevel.RepeatableRead, Ct);
        var record = await RecordStore.ReadAsync(connection, id, Ct);
        var migrated = await MigrateAsync(record);
        Assert.True(await RecordStore.TryReplaceAsync(stand.Database, id, record.Revision, await EncryptAsync(Updated), Ct));

        var error = await Assert.ThrowsAsync<PostgresException>(
            () => RecordStore.TryReplaceAsync(connection, id, record.Revision, migrated.Envelope, Ct));

        Assert.Equal(PostgresErrorCodes.SerializationFailure, error.SqlState);
        await transaction.RollbackAsync(Ct);
        Assert.Equal(Updated, await ReadAsync(id));
    }

    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Save_Record_Once_When_Two_Jobs_Migrate_It()
    {
        var id = await AddAsync();
        var record = await ReadRecordAsync(id);
        var results = await Task.WhenAll(MigrateAsync(record), MigrateAsync(record));

        var saved = await Task.WhenAll(
            results.Select(x => RecordStore.TryReplaceAsync(stand.Database, id, record.Revision, x.Envelope, Ct)));

        Assert.Single(saved, static x => x);
        Assert.Equal(Original, await ReadAsync(id));
        await AssertMigratedAsync(id);
    }

    [Fact]
    [Trait("Acceptance", "T13")]
    public async Task Should_Keep_Every_Update_When_Application_Writes_During_Job()
    {
        var ids = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => AddAsync()));

        await Task.WhenAll(ids.SelectMany((id, i) => new[] { RunJobAsync(id), UpdateAsync(id, [(byte)i, 1]) }));

        // The application still writes to the old route, so the second pass moves what it has written.
        await Task.WhenAll(ids.Select(RunJobAsync));
        for (var i = 0; i < ids.Length; i++)
        {
            Assert.Equal([(byte)i, 1], await ReadAsync(ids[i]));
            await AssertMigratedAsync(ids[i]);
        }
    }

    [Fact]
    [Trait("Acceptance", "T18")]
    public async Task Should_Keep_Old_Record_When_Job_Dies_Before_Commit()
    {
        var id = await AddAsync();
        var record = await ReadRecordAsync(id);
        var migrated = await MigrateAsync(record);
        await using var connection = await stand.Database.OpenConnectionAsync(Ct);
        await using var transaction = await connection.BeginTransactionAsync(Ct);
        Assert.True(await RecordStore.TryReplaceAsync(connection, id, record.Revision, migrated.Envelope, Ct));

        await RecordStore.TerminateAsync(stand.Database, connection, Ct);

        await Assert.ThrowsAnyAsync<NpgsqlException>(() => transaction.CommitAsync(Ct));
        var current = await ReadRecordAsync(id);
        Assert.Equal(record.Revision, current.Revision);
        Assert.Equal(record.Envelope, current.Envelope);
        Assert.Equal(Original, await ReadAsync(id));
    }

    [Fact]
    [Trait("Acceptance", "T18")]
    public async Task Should_Migrate_Record_When_Job_Is_Restarted_After_Failure()
    {
        var id = await AddAsync();

        // The previous run got the result from the KMS and died before saving it.
        _ = await MigrateAsync(await ReadRecordAsync(id));

        await RunJobAsync(id);

        Assert.Equal(Original, await ReadAsync(id));
        await AssertMigratedAsync(id);
    }

    private async Task<Guid> AddAsync() => await RecordStore.AddAsync(stand.Database, await EncryptAsync(Original), Ct);

    private Task<byte[]> EncryptAsync(byte[] plaintext) => _writer.Encryptor.EncryptAsync(plaintext, KeyshiftHost.Context, Ct);

    private Task<StoredRecord> ReadRecordAsync(Guid id) => RecordStore.ReadAsync(stand.Database, id, Ct);

    private Task<MigrationResult> MigrateAsync(StoredRecord record) =>
        _worker.Migrator.MigrateAsync(record.Envelope, KeyshiftHost.Context, Ct);

    private async Task<byte[]> ReadAsync(Guid id) => await _worker.ReadAsync((await ReadRecordAsync(id)).Envelope, Ct);

    private async Task AssertMigratedAsync(Guid id) =>
        Assert.Equal(MigrationAction.Unchanged, (await MigrateAsync(await ReadRecordAsync(id))).Action);

    /// <summary>Job loop from the migration guide.</summary>
    private async Task RunJobAsync(Guid id)
    {
        while (true)
        {
            var record = await ReadRecordAsync(id);
            var result = await MigrateAsync(record);
            if (result.Action == MigrationAction.Unchanged
                || await RecordStore.TryReplaceAsync(stand.Database, id, record.Revision, result.Envelope, Ct))
            {
                return;
            }
        }
    }

    private async Task UpdateAsync(Guid id, byte[] plaintext)
    {
        var envelope = await EncryptAsync(plaintext);
        while (!await RecordStore.TryReplaceAsync(stand.Database, id, (await ReadRecordAsync(id)).Revision, envelope, Ct))
        {
        }
    }

    /// <summary>Starts the replacement while the application's update is not finished, then finishes the update.</summary>
    private async Task<bool> ReplaceDuringUpdateAsync(
        Guid id, StoredRecord record, MigrationResult migrated, Func<NpgsqlTransaction, Task> finishAsync)
    {
        await using var connection = await stand.Database.OpenConnectionAsync(Ct);
        await using var transaction = await connection.BeginTransactionAsync(Ct);
        Assert.True(await RecordStore.TryReplaceAsync(connection, id, record.Revision, await EncryptAsync(Updated), Ct));

        var replacement = RecordStore.TryReplaceAsync(stand.Database, id, record.Revision, migrated.Envelope, Ct);
        await RecordStore.WaitUntilBlockingAsync(stand.Database, connection, Ct);
        await finishAsync(transaction);
        return await replacement;
    }
}
