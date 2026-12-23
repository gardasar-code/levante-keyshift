using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Table with plaintext that gets an envelope column. The SQL is the one from docs/operations/plaintext.md.</summary>
internal sealed class ProfileStore(NpgsqlDataSource database)
{
    /// <summary>The table before the SDK was introduced.</summary>
    public async Task CreateTableAsync(CancellationToken ct)
    {
        await ExecuteAsync("DROP TABLE IF EXISTS profiles", ct);
        await ExecuteAsync(
            "CREATE TABLE profiles (id uuid PRIMARY KEY, tenant_id uuid NOT NULL, email text NOT NULL, revision bigint NOT NULL)", ct);
    }

    public Task AddEnvelopeColumnAsync(CancellationToken ct) =>
        ExecuteAsync("ALTER TABLE profiles ADD COLUMN email_envelope bytea", ct);

    public Task CreateUnfilledIndexAsync(CancellationToken ct) => ExecuteAsync(
        "CREATE INDEX CONCURRENTLY profiles_unfilled ON profiles (id) WHERE email_envelope IS NULL", ct);

    public Task DropUnfilledIndexAsync(CancellationToken ct) => ExecuteAsync("DROP INDEX CONCURRENTLY profiles_unfilled", ct);

    public Task AllowMissingPlaintextAsync(CancellationToken ct) =>
        ExecuteAsync("ALTER TABLE profiles ALTER COLUMN email DROP NOT NULL", ct);

    public Task DropPlaintextAsync(CancellationToken ct) => ExecuteAsync("ALTER TABLE profiles DROP COLUMN email", ct);

    /// <summary>Write of the application version that does not know about the envelope.</summary>
    public Task AddPlaintextAsync(Guid id, Guid tenantId, string email, CancellationToken ct) => ExecuteAsync(
        "INSERT INTO profiles (id, tenant_id, email, revision) VALUES ($1, $2, $3, 1)", ct, id, tenantId, email);

    /// <inheritdoc cref="AddPlaintextAsync"/>
    public Task UpdatePlaintextAsync(Guid id, string email, CancellationToken ct) =>
        ExecuteAsync("UPDATE profiles SET email = $2 WHERE id = $1", ct, id, email);

    public Task AddAsync(Guid id, Guid tenantId, string email, byte[] envelope, CancellationToken ct) => ExecuteAsync(
        "INSERT INTO profiles (id, tenant_id, email, email_envelope, revision) VALUES ($1, $2, $3, $4, 1)",
        ct, id, tenantId, email, envelope);

    public async Task UpdateAsync(Guid id, string email, byte[] envelope, CancellationToken ct)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        await UpdateAsync(connection, id, email, envelope, ct);
    }

    public static Task UpdateAsync(NpgsqlConnection connection, Guid id, string email, byte[] envelope, CancellationToken ct) =>
        ExecuteAsync(
            connection,
            "UPDATE profiles SET email = $2, email_envelope = $3, revision = revision + 1 WHERE id = $1",
            ct, id, email, envelope);

    public Task AddEnvelopeAsync(Guid id, Guid tenantId, byte[] envelope, CancellationToken ct) => ExecuteAsync(
        "INSERT INTO profiles (id, tenant_id, email_envelope, revision) VALUES ($1, $2, $3, 1)", ct, id, tenantId, envelope);

    public Task UpdateEnvelopeAsync(Guid id, byte[] envelope, CancellationToken ct) => ExecuteAsync(
        "UPDATE profiles SET email_envelope = $2, revision = revision + 1 WHERE id = $1", ct, id, envelope);

    /// <returns><see langword="false"/> if the record has another revision by now.</returns>
    public async Task<bool> TryFillAsync(Guid id, long revision, byte[] envelope, CancellationToken ct) => await ExecuteAsync(
        "UPDATE profiles SET email_envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2",
        ct, id, revision, envelope) == 1;

    public Task<List<Profile>> ReadUnfilledAsync(int count, CancellationToken ct) => ReadAsync(
        """
        SELECT id, tenant_id, email, revision, email_envelope FROM profiles
        WHERE email_envelope IS NULL ORDER BY id LIMIT $1
        """,
        ct, count);

    public Task<List<Profile>> ReadPageAsync(Guid after, int count, CancellationToken ct) => ReadAsync(
        """
        SELECT id, tenant_id, email, revision, email_envelope FROM profiles
        WHERE id > $1 ORDER BY id LIMIT $2
        """,
        ct, after, count);

    public async Task<long> CountUnfilledAsync(CancellationToken ct)
    {
        await using var command = database.CreateCommand("SELECT count(*) FROM profiles WHERE email_envelope IS NULL");
        return (long)(await command.ExecuteScalarAsync(ct))!;
    }

    public async Task<byte[]> ReadEnvelopeAsync(Guid id, CancellationToken ct)
    {
        await using var command = database.CreateCommand("SELECT email_envelope FROM profiles WHERE id = $1");
        command.Parameters.Add(new() { Value = id });
        return (byte[])(await command.ExecuteScalarAsync(ct))!;
    }

    private async Task<List<Profile>> ReadAsync(string sql, CancellationToken ct, params object[] values)
    {
        await using var command = database.CreateCommand(sql);
        AddParameters(command, values);
        await using var reader = await command.ExecuteReaderAsync(ct);
        var profiles = new List<Profile>();
        while (await reader.ReadAsync(ct))
        {
            profiles.Add(new Profile(
                reader.GetGuid(0),
                reader.GetGuid(1),
                reader.GetString(2),
                reader.GetInt64(3),
                await reader.IsDBNullAsync(4, ct) ? null : reader.GetFieldValue<byte[]>(4)));
        }

        return profiles;
    }

    private async Task<int> ExecuteAsync(string sql, CancellationToken ct, params object[] values)
    {
        await using var connection = await database.OpenConnectionAsync(ct);
        return await ExecuteAsync(connection, sql, ct, values);
    }

    private static async Task<int> ExecuteAsync(NpgsqlConnection connection, string sql, CancellationToken ct, params object[] values)
    {
        await using var command = new NpgsqlCommand(sql, connection);
        AddParameters(command, values);
        return await command.ExecuteNonQueryAsync(ct);
    }

    private static void AddParameters(NpgsqlCommand command, object[] values)
    {
        foreach (var value in values)
        {
            command.Parameters.Add(new() { Value = value });
        }
    }
}

internal sealed record Profile(Guid Id, Guid TenantId, string Email, long Revision, byte[]? Envelope);
