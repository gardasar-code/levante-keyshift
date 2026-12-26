using System.Net.Sockets;
using Npgsql;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>Profiles in PostgreSQL. Sees only envelopes. Each method is one statement, so there are no open transactions.</summary>
internal sealed partial class ProfileRepository(NpgsqlDataSource database, ILogger<ProfileRepository> logger)
{
    /// <summary>Any number that no other user of advisory locks in this database has.</summary>
    private const long MigrationLock = 0x6B65797368696674;

    public Task CreateTableAsync(CancellationToken cancellationToken) => ExecuteAsync(
        """
        CREATE TABLE IF NOT EXISTS profiles (
            id uuid PRIMARY KEY, tenant_id uuid NOT NULL, email_envelope bytea NOT NULL, revision bigint NOT NULL)
        """,
        cancellationToken);

    public Task AddAsync(Guid id, Guid tenantId, byte[] envelope, CancellationToken cancellationToken) => ExecuteAsync(
        "INSERT INTO profiles (id, tenant_id, email_envelope, revision) VALUES ($1, $2, $3, 1)",
        cancellationToken, id, tenantId, envelope);

    /// <returns><see langword="null"/> if this tenant has no such record.</returns>
    public async Task<byte[]?> FindEnvelopeAsync(Guid id, Guid tenantId, CancellationToken cancellationToken)
    {
        await using var command = CreateCommand(
            "SELECT email_envelope FROM profiles WHERE id = $1 AND tenant_id = $2", id, tenantId);
        return (byte[]?)await command.ExecuteScalarAsync(cancellationToken);
    }

    public async Task<bool> ExistsAsync(Guid id, Guid tenantId, CancellationToken cancellationToken)
    {
        await using var command = CreateCommand(
            "SELECT EXISTS (SELECT 1 FROM profiles WHERE id = $1 AND tenant_id = $2)", id, tenantId);
        return (bool)(await command.ExecuteScalarAsync(cancellationToken))!;
    }

    /// <summary>
    /// Replaces the value whatever it was, the last write wins. The revision still grows: this is how the migration job notices
    /// the change. If the new value depends on the old one, compare the revision here as well.
    /// </summary>
    /// <returns><see langword="false"/> if this tenant has no such record.</returns>
    public async Task<bool> UpdateAsync(Guid id, Guid tenantId, byte[] envelope, CancellationToken cancellationToken) =>
        await ExecuteAsync(
            "UPDATE profiles SET email_envelope = $3, revision = revision + 1 WHERE id = $1 AND tenant_id = $2",
            cancellationToken, id, tenantId, envelope) == 1;

    /// <summary>Records of all tenants after the given id, for the migration job only.</summary>
    public Task<List<StoredProfile>> ReadPageAsync(Guid after, int count, CancellationToken cancellationToken) => ReadAsync(
        "SELECT id, tenant_id, revision, email_envelope FROM profiles WHERE id > $1 ORDER BY id LIMIT $2",
        cancellationToken, after, count);

    /// <summary>Current versions of the given records, for the migration job only. Deleted records are missing.</summary>
    public Task<List<StoredProfile>> ReadManyAsync(Guid[] ids, CancellationToken cancellationToken) => ReadAsync(
        "SELECT id, tenant_id, revision, email_envelope FROM profiles WHERE id = ANY ($1) ORDER BY id", cancellationToken, ids);

    /// <summary>Saves a migrated envelope. The database itself compares the revision.</summary>
    /// <returns><see langword="false"/> if the record has another revision by now.</returns>
    public async Task<bool> TryReplaceAsync(
        Guid id, long revision, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
    {
        try
        {
            return await ExecuteAsync(
                "UPDATE profiles SET email_envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2",
                cancellationToken, id, revision, envelope) == 1;
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.SerializationFailure)
        {
            // The same conflict if the database is configured with REPEATABLE READ or SERIALIZABLE.
            return false;
        }
    }

    /// <summary>
    /// Runs the action while no other instance does. The lock belongs to a session and not to a transaction, so it needs a direct
    /// connection or a pooler in session mode. If the session breaks, two instances may run at once: the revision still protects.
    /// </summary>
    /// <returns><see langword="false"/> if another instance has the lock. The action was not started.</returns>
    public async Task<bool> TryRunExclusivelyAsync(Func<Task> action, CancellationToken cancellationToken)
    {
        await using var connection = await database.OpenConnectionAsync(cancellationToken);
        await using var command = new NpgsqlCommand("SELECT pg_try_advisory_lock($1)", connection);
        command.Parameters.Add(new() { Value = MigrationLock });
        if (!(bool)(await command.ExecuteScalarAsync(cancellationToken))!)
        {
            return false;
        }

        try
        {
            await action();
            return true;
        }
        finally
        {
            await UnlockAsync(command);
        }
    }

    /// <summary>The connection goes back to the pool, so without this the session and its lock would stay.</summary>
    private async Task UnlockAsync(NpgsqlCommand command)
    {
        command.CommandText = "SELECT pg_advisory_unlock($1)";
        command.CommandTimeout = 5;
        try
        {
            await command.ExecuteScalarAsync(CancellationToken.None);
        }
        catch (Exception error) when (error is NpgsqlException or InvalidOperationException or IOException or SocketException)
        {
            // A broken session has already released the lock. The result or the error of the action must not be lost because of it.
            LogUnlockFailed(logger, error);
        }
    }

    private async Task<List<StoredProfile>> ReadAsync(string sql, CancellationToken cancellationToken, params object[] values)
    {
        await using var command = CreateCommand(sql, values);
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var records = new List<StoredProfile>();
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(new StoredProfile(
                reader.GetGuid(0), reader.GetGuid(1), reader.GetInt64(2), reader.GetFieldValue<byte[]>(3)));
        }

        return records;
    }

    private async Task<int> ExecuteAsync(string sql, CancellationToken cancellationToken, params object[] values)
    {
        await using var command = CreateCommand(sql, values);
        return await command.ExecuteNonQueryAsync(cancellationToken);
    }

    private NpgsqlCommand CreateCommand(string sql, params object[] values)
    {
        var command = database.CreateCommand(sql);
        foreach (var value in values)
        {
            command.Parameters.Add(new() { Value = value });
        }

        return command;
    }

    [LoggerMessage(Level = LogLevel.Warning, Message = "The session with the lock of the migration job was lost.")]
    private static partial void LogUnlockFailed(ILogger logger, Exception exception);
}

internal sealed record StoredProfile(Guid Id, Guid TenantId, long Revision, byte[] Envelope);
