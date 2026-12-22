using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Records in PostgreSQL with conditional replacement by revision, as the migration guide requires.</summary>
internal static class RecordStore
{
    public static async Task CreateTableAsync(NpgsqlDataSource database, CancellationToken ct)
    {
        await using var command = database.CreateCommand(
            "CREATE TABLE IF NOT EXISTS records (id uuid PRIMARY KEY, revision bigint NOT NULL, envelope bytea NOT NULL)");
        await command.ExecuteNonQueryAsync(ct);
    }

    public static async Task<Guid> AddAsync(NpgsqlDataSource database, byte[] envelope, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        await using var command = database.CreateCommand("INSERT INTO records (id, revision, envelope) VALUES ($1, 1, $2)");
        command.Parameters.Add(new() { Value = id });
        command.Parameters.Add(new() { Value = envelope });
        await command.ExecuteNonQueryAsync(ct);
        return id;
    }

    public static async Task<StoredRecord> ReadAsync(NpgsqlDataSource database, Guid id, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        return await ReadAsync(connection, id, ct);
    }

    public static async Task<StoredRecord> ReadAsync(NpgsqlConnection connection, Guid id, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand("SELECT revision, envelope FROM records WHERE id = $1", connection);
        command.Parameters.Add(new() { Value = id });
        await using var reader = await command.ExecuteReaderAsync(ct);
        Assert.True(await reader.ReadAsync(ct));
        return new StoredRecord(reader.GetInt64(0), reader.GetFieldValue<byte[]>(1));
    }

    public static async Task<bool> TryReplaceAsync(
        NpgsqlDataSource database, Guid id, long revision, ReadOnlyMemory<byte> envelope, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        return await TryReplaceAsync(connection, id, revision, envelope, ct);
    }

    /// <returns><see langword="false"/> if the record has another revision by now.</returns>
    public static async Task<bool> TryReplaceAsync(
        NpgsqlConnection connection, Guid id, long revision, ReadOnlyMemory<byte> envelope, CancellationToken ct)
    {
        await using var command = new NpgsqlCommand(
            "UPDATE records SET envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2", connection);
        command.Parameters.Add(new() { Value = id });
        command.Parameters.Add(new() { Value = revision });
        command.Parameters.Add(new() { Value = envelope });
        return await command.ExecuteNonQueryAsync(ct) == 1;
    }

    /// <summary>Waits until another session is blocked by a lock this connection holds.</summary>
    public static async Task WaitUntilBlockingAsync(NpgsqlDataSource database, NpgsqlConnection holder, CancellationToken ct)
    {
        await using var command = database.CreateCommand(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))");
        command.Parameters.Add(new() { Value = holder.ProcessID });
        while (!(bool)(await command.ExecuteScalarAsync(ct))!)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(20), ct);
        }
    }

    /// <summary>Breaks the session on the server side: for the database, the client process has died.</summary>
    public static async Task TerminateAsync(NpgsqlDataSource database, NpgsqlConnection victim, CancellationToken ct)
    {
        await using var command = database.CreateCommand("SELECT pg_terminate_backend($1, 10000)");
        command.Parameters.Add(new() { Value = victim.ProcessID });
        Assert.True((bool)(await command.ExecuteScalarAsync(ct))!);
    }
}

internal sealed record StoredRecord(long Revision, byte[] Envelope);
