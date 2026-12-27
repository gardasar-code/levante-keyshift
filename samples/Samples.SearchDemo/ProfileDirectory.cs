using System.Text;
using Npgsql;

namespace Levante.Keyshift.Samples.SearchDemo;

/// <summary>What an instance of the application writes and searches while an index key is being replaced.</summary>
/// <param name="Written">Names of the indexes that every write fills.</param>
/// <param name="Searched">Name of the index used for a search.</param>
internal sealed record IndexStage(string[] Written, string Searched)
{
    /// <summary>Normal operation before the replacement.</summary>
    public static readonly IndexStage First = new(["v1"], "v1");

    /// <summary>The new index is being filled, the old one still answers and keeps emails unique.</summary>
    public static readonly IndexStage Both = new(["v1", "v2"], "v1");

    /// <summary>The new index answers. The old one is still written, so the previous stage can come back.</summary>
    public static readonly IndexStage Switched = new(["v1", "v2"], "v2");

    /// <summary>Only the new index is used. Drop the unique index on the old column before this stage.</summary>
    public static readonly IndexStage Second = new(["v2"], "v2");
}

/// <summary>Profiles with an encrypted email that can be found and is unique within a tenant.</summary>
internal sealed class ProfileDirectory(
    NpgsqlDataSource database, IEnvelopeEncryptor encryptor, ISearchIndexer indexer, IndexStage stage)
{
    private const string Purpose = "profile.email";

    /// <summary>
    /// The only place that decides which emails are equal. A change of these rules changes the indexes, so it needs the same steps as a
    /// new key, with the old rules for the old column until it is no longer used.
    /// </summary>
    public static string Normalize(string email) => email.Trim().Normalize(NormalizationForm.FormC).ToLowerInvariant();

    /// <summary>The index column has all 32 bytes. The database finds and compares it as any other value.</summary>
    public static Task CreateTableAsync(NpgsqlDataSource database, CancellationToken ct) => ExecuteAsync(
        database,
        """
        CREATE TABLE profiles (
            id uuid PRIMARY KEY,
            tenant_id uuid NOT NULL,
            revision bigint NOT NULL,
            email bytea NOT NULL,
            email_index bytea);
        CREATE UNIQUE INDEX profiles_email ON profiles (tenant_id, email_index);
        """,
        ct);

    /// <summary>Before the stage <see cref="IndexStage.Both"/>.</summary>
    public static Task AddSecondColumnAsync(NpgsqlDataSource database, CancellationToken ct) =>
        ExecuteAsync(database, "ALTER TABLE profiles ADD COLUMN email_index_v2 bytea", ct);

    /// <summary>
    /// After <see cref="RebuildAsync"/> has found nothing to correct. Earlier a stale value in the new column could refuse an email that is
    /// free. CONCURRENTLY does not stop writes.
    /// </summary>
    public static Task CreateSecondIndexAsync(NpgsqlDataSource database, CancellationToken ct) =>
        ExecuteAsync(database, "CREATE UNIQUE INDEX CONCURRENTLY profiles_email_v2 ON profiles (tenant_id, email_index_v2)", ct);

    /// <summary>
    /// After every instance has the stage <see cref="IndexStage.Switched"/> and before the first one has <see cref="IndexStage.Second"/>. That
    /// stage leaves old values in the first column, and they would refuse emails that are free.
    /// </summary>
    public static Task DropFirstIndexAsync(NpgsqlDataSource database, CancellationToken ct) =>
        ExecuteAsync(database, "DROP INDEX CONCURRENTLY profiles_email", ct);

    /// <summary>After every instance has the stage <see cref="IndexStage.Second"/>.</summary>
    public static Task DropFirstColumnAsync(NpgsqlDataSource database, CancellationToken ct) =>
        ExecuteAsync(database, "ALTER TABLE profiles DROP COLUMN email_index", ct);

    /// <returns>Identifier, or <see langword="null"/> if the tenant already has this email.</returns>
    public async Task<Guid?> AddAsync(Guid tenantId, string email, CancellationToken ct)
    {
        var id = Guid.NewGuid();
        var columns = await ProtectAsync(tenantId, id, email, ct);
        var isAdded = await TryWriteAsync(
            $"INSERT INTO profiles (id, tenant_id, revision, {string.Join(", ", columns.Keys)}) "
                + $"VALUES ($1, $2, 1, {string.Join(", ", columns.Select(static (_, i) => $"${i + 3}"))})",
            [id, tenantId, .. columns.Values],
            ct);
        return isAdded ? id : null;
    }

    /// <summary>Changes the email and its indexes in one statement.</summary>
    /// <returns><see langword="false"/> if the tenant already has this email or the record has changed.</returns>
    public async Task<bool> TryChangeAsync(Profile profile, string email, CancellationToken ct)
    {
        var columns = await ProtectAsync(profile.TenantId, profile.Id, email, ct);
        return await TryWriteAsync(
            $"UPDATE profiles SET revision = revision + 1, {string.Join(", ", columns.Keys.Select(static (x, i) => $"{x} = ${i + 3}"))} "
                + "WHERE id = $1 AND revision = $2",
            [profile.Id, profile.Revision, .. columns.Values],
            ct);
    }

    /// <summary>Finds a profile by its email.</summary>
    public async Task<Profile?> FindAsync(Guid tenantId, string email, CancellationToken ct)
    {
        var index = await indexer.ComputeStringAsync(Normalize(email), CreateIndexContext(tenantId, stage.Searched), ct);
        await using var command = database.CreateCommand(
            $"SELECT id, revision, email FROM profiles WHERE tenant_id = $1 AND {GetColumn(stage.Searched)} = $2");
        command.Parameters.Add(new() { Value = tenantId });
        command.Parameters.Add(new() { Value = index });
        var rows = new List<(Guid Id, long Revision, byte[] Envelope)>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                rows.Add((reader.GetGuid(0), reader.GetInt64(1), reader.GetFieldValue<byte[]>(2)));
            }
        }

        // The connection is free again: a slow KMS must not hold it.
        foreach (var (id, revision, envelope) in rows)
        {
            // The index only selects candidates: someone who can write to the database could have moved it to another record.
            var found = await DecryptAsync(tenantId, id, envelope, ct);
            if (Normalize(found) == Normalize(email))
            {
                return new Profile(id, tenantId, revision, found);
            }
        }

        return null;
    }

    /// <summary>
    /// Goes over the whole table and corrects the second index. A value that is present may still be wrong: an instance of the previous
    /// release changes the email and does not know about the new column. So every value is calculated and compared.
    /// </summary>
    /// <returns>Number of records that were wrong or changed during the pass. Repeat until it is zero.</returns>
    public async Task<int> RebuildAsync(CancellationToken ct)
    {
        var differences = 0;
        var after = Guid.Empty;
        while (await ReadPageAsync(after, ct) is { Count: > 0 } page)
        {
            after = page[^1].Profile.Id;
            var indexes = await indexer.ComputeBatchAsync(
                [.. page.Select(static x => new SearchIndexItem(
                    Encoding.UTF8.GetBytes(Normalize(x.Profile.Email)), CreateIndexContext(x.Profile.TenantId, "v2")))],
                ct);
            for (var i = 0; i < page.Count; i++)
            {
                var index = indexes[i].Index ?? throw indexes[i].Error!;
                if (!index.Span.SequenceEqual(page[i].Index))
                {
                    // The revision keeps a newer email. The record then counts as a difference, and the next pass reads it again.
                    differences++;
                    await TryWriteAsync(
                        "UPDATE profiles SET email_index_v2 = $3 WHERE id = $1 AND revision = $2",
                        [page[i].Profile.Id, page[i].Profile.Revision, index],
                        ct);
                }
            }
        }

        return differences;
    }

    private static string GetColumn(string indexName) => indexName == "v1" ? "email_index" : "email_index_v2";

    private static SearchIndexContext CreateIndexContext(Guid tenantId, string name) => SearchIndexContext.Create(tenantId, Purpose, name);

    private static EncryptionContext CreateContext(Guid tenantId, Guid id) => EncryptionContext.Create(tenantId, Purpose, id.ToString("D"));

    private static async Task ExecuteAsync(NpgsqlDataSource database, string sql, CancellationToken ct)
    {
        await using var command = database.CreateCommand(sql);
        await command.ExecuteNonQueryAsync(ct);
    }

    /// <summary>Encrypts the email and calculates its indexes. An error here means that nothing is saved.</summary>
    private async Task<Dictionary<string, object>> ProtectAsync(Guid tenantId, Guid id, string email, CancellationToken ct)
    {
        var columns = new Dictionary<string, object>
        {
            ["email"] = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, id), ct),
        };
        foreach (var name in stage.Written)
        {
            columns[GetColumn(name)] = await indexer.ComputeStringAsync(Normalize(email), CreateIndexContext(tenantId, name), ct);
        }

        return columns;
    }

    private async Task<bool> TryWriteAsync(string sql, object[] values, CancellationToken ct)
    {
        await using var command = database.CreateCommand(sql);
        foreach (var value in values)
        {
            command.Parameters.Add(new() { Value = value });
        }

        try
        {
            return await command.ExecuteNonQueryAsync(ct) == 1;
        }
        catch (PostgresException error) when (error.SqlState == PostgresErrorCodes.UniqueViolation)
        {
            return false;
        }
    }

    private async Task<string> DecryptAsync(Guid tenantId, Guid id, byte[] envelope, CancellationToken ct)
    {
        using var plaintext = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, id), ct);
        return Encoding.UTF8.GetString(plaintext.Span);
    }

    private async Task<List<(Profile Profile, byte[] Index)>> ReadPageAsync(Guid after, CancellationToken ct)
    {
        await using var command = database.CreateCommand(
            "SELECT id, tenant_id, revision, email, email_index_v2 FROM profiles WHERE id > $1 ORDER BY id LIMIT 128");
        command.Parameters.Add(new() { Value = after });
        var rows = new List<(Guid Id, Guid TenantId, long Revision, byte[] Envelope, byte[] Index)>();
        await using (var reader = await command.ExecuteReaderAsync(ct))
        {
            while (await reader.ReadAsync(ct))
            {
                rows.Add((
                    reader.GetGuid(0),
                    reader.GetGuid(1),
                    reader.GetInt64(2),
                    reader.GetFieldValue<byte[]>(3),
                    await reader.IsDBNullAsync(4, ct) ? [] : reader.GetFieldValue<byte[]>(4)));
            }
        }

        using var emails = await encryptor.DecryptBatchAsync(
            [.. rows.Select(static x => new EnvelopeBatchItem(x.Envelope, CreateContext(x.TenantId, x.Id)))], ct);
        return
        [
            .. rows.Zip(emails, static (row, item) => (
                new Profile(
                    row.Id, row.TenantId, row.Revision, Encoding.UTF8.GetString((item.Plaintext ?? throw item.Error!).Span)),
                row.Index)),
        ];
    }
}

/// <summary>Decrypted profile. The text is hidden from logs.</summary>
internal sealed record Profile(Guid Id, Guid TenantId, long Revision, string Email)
{
    public override string ToString() => $"Profile {Id}";
}
