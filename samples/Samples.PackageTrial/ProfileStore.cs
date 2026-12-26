using System.Text;
using Npgsql;

namespace Levante.Keyshift.Samples.PackageTrial;

/// <summary>Profiles in PostgreSQL with an encrypted email. The KMS is never called inside a transaction.</summary>
internal sealed class ProfileStore(NpgsqlDataSource database, IEnvelopeEncryptor encryptor, IEnvelopeMigrator migrator)
{
    /// <summary>The same context for writing, reading and migration.</summary>
    public static EncryptionContext CreateContext(Guid tenantId, Guid id) =>
        EncryptionContext.Create(tenantId, "profile.email", id.ToString());

    public Task CreateTableAsync(CancellationToken cancellationToken) => ExecuteAsync(
        """
        CREATE TABLE profiles (
            id uuid PRIMARY KEY, tenant_id uuid NOT NULL, email_envelope bytea NOT NULL, revision bigint NOT NULL)
        """,
        cancellationToken);

    public async Task AddAsync(Guid tenantId, Guid id, string email, CancellationToken cancellationToken)
    {
        var envelope = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, id), cancellationToken);
        await ExecuteAsync("INSERT INTO profiles VALUES ($1, $2, $3, 1)", cancellationToken, id, tenantId, envelope);
    }

    public async Task UpdateAsync(Guid tenantId, Guid id, string email, CancellationToken cancellationToken)
    {
        var envelope = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, id), cancellationToken);
        var count = await ExecuteAsync(
            "UPDATE profiles SET email_envelope = $3, revision = revision + 1 WHERE id = $1 AND tenant_id = $2",
            cancellationToken, id, tenantId, envelope);
        if (count != 1)
        {
            throw new TrialFailedException("A profile disappeared from the database.");
        }
    }

    public async Task<string> ReadAsync(Guid tenantId, Guid id, CancellationToken cancellationToken)
    {
        await using var command = CreateCommand(
            "SELECT email_envelope FROM profiles WHERE id = $1 AND tenant_id = $2", id, tenantId);
        var envelope = (byte[]?)await command.ExecuteScalarAsync(cancellationToken)
            ?? throw new TrialFailedException("A profile disappeared from the database.");
        using var email = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, id), cancellationToken);
        return Encoding.UTF8.GetString(email.Span);
    }

    public async Task<List<StoredProfile>> ReadAllAsync(CancellationToken cancellationToken)
    {
        await using var command = CreateCommand("SELECT id, tenant_id, revision, email_envelope FROM profiles ORDER BY id");
        await using var reader = await command.ExecuteReaderAsync(cancellationToken);
        var records = new List<StoredProfile>();
        while (await reader.ReadAsync(cancellationToken))
        {
            records.Add(new StoredProfile(
                reader.GetGuid(0), reader.GetGuid(1), reader.GetInt64(2), reader.GetFieldValue<byte[]>(3)));
        }

        return records;
    }

    /// <summary>One pass over records read before. A record that was changed meanwhile is left for the next pass.</summary>
    public async Task<(int Moved, int Conflicts)> MigrateAsync(List<StoredProfile> records, CancellationToken cancellationToken)
    {
        var (moved, conflicts) = (0, 0);
        foreach (var page in records.Chunk(EnvelopeBatch.MaxCount))
        {
            var results = await migrator.MigrateBatchAsync(
                [.. page.Select(static x => new EnvelopeBatchItem(x.Envelope, CreateContext(x.TenantId, x.Id)))], cancellationToken);
            for (var i = 0; i < results.Count; i++)
            {
                if (results[i].Error is { } error)
                {
                    throw error;
                }

                var result = results[i].Result!.Value;
                if (result.Action == MigrationAction.Unchanged)
                {
                    continue;
                }

                // The database compares the revision, so a newer value of the application is never overwritten.
                var count = await ExecuteAsync(
                    "UPDATE profiles SET email_envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2",
                    cancellationToken, page[i].Id, page[i].Revision, result.Envelope);
                moved += count;
                conflicts += 1 - count;
            }
        }

        return (moved, conflicts);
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
}

internal sealed record StoredProfile(Guid Id, Guid TenantId, long Revision, byte[] Envelope);
