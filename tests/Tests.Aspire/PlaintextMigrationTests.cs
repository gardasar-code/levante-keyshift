using System.Text;
using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Steps from docs/operations/plaintext.md on a table that already stores plaintext.</summary>
public sealed class PlaintextMigrationTests(StandFixture stand) : IAsyncLifetime
{
    private const int BatchSize = 5;
    private const string Original = "old@example.com";
    private const string Updated = "new@example.com";

    private static readonly Guid Tenant = Guid.NewGuid();

    private readonly ProfileStore _store = new(stand.Database);
    private TransitRole _role = null!;
    private KeyshiftHost _host = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        _role = await TransitRole.CreateAsync(stand, "vault", Ct);
        _host = new KeyshiftHost(("kms", _role.Configure));
        await _store.CreateTableAsync(Ct);
    }

    public async ValueTask DisposeAsync()
    {
        await _host.DisposeAsync();
        _role.Dispose();
    }

    /// <summary>The job has read the old value and waits for the row lock while the application commits a new one.</summary>
    [Fact]
    public async Task Should_Keep_Update_When_It_Is_Committed_During_Fill()
    {
        var ids = await PrepareAsync(count: 3);
        var envelope = await EncryptAsync(ids[0], Updated);
        await using var connection = await stand.Database.OpenConnectionAsync(Ct);
        await using var transaction = await connection.BeginTransactionAsync(Ct);
        await ProfileStore.UpdateAsync(connection, ids[0], Updated, envelope, Ct);

        var job = FillAsync(BatchSize, Ct);
        await RecordStore.WaitUntilBlockingAsync(stand.Database, connection, Ct);
        await transaction.CommitAsync(Ct);
        await job;

        var profiles = await _store.ReadPageAsync(Guid.Empty, ids.Count, Ct);
        Assert.Equal([Updated, Original, Original], profiles.Select(static x => x.Email));
        Assert.Equal(envelope, profiles[0].Envelope);
        await AssertCoveredAsync();
    }

    [Fact]
    public async Task Should_Keep_Every_Update_When_Application_Writes_During_Fill()
    {
        var ids = await PrepareAsync(count: 20);

        await Task.WhenAll(ids.Select((id, i) => UpdateAsync(id, Tenant, $"{i}@example.com", Ct)).Append(FillAsync(BatchSize, Ct)));

        var profiles = await _store.ReadPageAsync(Guid.Empty, ids.Count, Ct);
        Assert.Equal(ids.Select(static (_, i) => $"{i}@example.com"), profiles.Select(static x => x.Email));
        await AssertCoveredAsync();
    }

    [Fact]
    public async Task Should_Continue_Fill_When_Job_Was_Stopped()
    {
        var ids = await PrepareAsync(count: 20);
        await using var connection = await stand.Database.OpenConnectionAsync(Ct);
        await using var transaction = await connection.BeginTransactionAsync(Ct);
        await using var command = new NpgsqlCommand("SELECT id FROM profiles WHERE id = $1 FOR UPDATE", connection);
        command.Parameters.Add(new() { Value = ids[BatchSize] });
        await command.ExecuteScalarAsync(Ct);
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        // The lock is in the second batch, so the job stops with the first one saved.
        var job = FillAsync(BatchSize, stop.Token);
        await RecordStore.WaitUntilBlockingAsync(stand.Database, connection, Ct);
        await stop.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => job);
        await transaction.RollbackAsync(Ct);
        Assert.InRange(await _store.CountUnfilledAsync(Ct), 1, ids.Count - BatchSize);

        await FillAsync(BatchSize, Ct);

        // Revision 2 means exactly one write: the second run did not repeat the work of the first.
        Assert.All(await _store.ReadPageAsync(Guid.Empty, ids.Count, Ct), static x => Assert.Equal(2, x.Revision));
        await AssertCoveredAsync();
    }

    /// <summary>An instance of the previous version changes only the plaintext and does not increase the revision.</summary>
    [Fact]
    public async Task Should_Find_And_Fix_Stale_Envelope_When_Old_Version_Wrote_Plaintext()
    {
        var ids = await PrepareAsync(count: 7);
        await UpdateAsync(ids[^1], Tenant, Original, Ct);
        await _store.UpdatePlaintextAsync(ids[^1], Updated, Ct);
        await FillAsync(BatchSize, Ct);
        Assert.Equal(0, await _store.CountUnfilledAsync(Ct));

        Assert.Equal(1, await CheckAsync(BatchSize, Ct));

        await AssertCoveredAsync();
        Assert.Equal(Updated, await ReadAsync(ids[^1]));
    }

    [Fact]
    public async Task Should_Read_Records_When_Plaintext_Is_Deleted()
    {
        var ids = await PrepareAsync(count: 3);
        var added = Guid.CreateVersion7();
        await _store.AddAsync(added, Tenant, Original, await EncryptAsync(added, Original), Ct);
        await FillAsync(BatchSize, Ct);
        await AssertCoveredAsync();
        await _store.DropUnfilledIndexAsync(Ct);

        await _store.AllowMissingPlaintextAsync(Ct);
        await _store.UpdateEnvelopeAsync(ids[0], await EncryptAsync(ids[0], Updated), Ct);
        var last = Guid.CreateVersion7();
        await _store.AddEnvelopeAsync(last, Tenant, await EncryptAsync(last, Updated), Ct);
        await _store.DropPlaintextAsync(Ct);

        Assert.Equal(Updated, await ReadAsync(ids[0]));
        Assert.Equal(Original, await ReadAsync(ids[1]));
        Assert.Equal(Original, await ReadAsync(added));
        Assert.Equal(Updated, await ReadAsync(last));
    }

    /// <summary>Records written before the envelope column appeared.</summary>
    /// <returns>Identifiers in the order in which the job goes through them.</returns>
    private async Task<IReadOnlyList<Guid>> PrepareAsync(int count)
    {
        for (var i = 0; i < count; i++)
        {
            await _store.AddPlaintextAsync(Guid.NewGuid(), Tenant, Original, Ct);
        }

        await _store.AddEnvelopeColumnAsync(Ct);
        await _store.CreateUnfilledIndexAsync(Ct);
        return [.. (await _store.ReadUnfilledAsync(count, Ct)).Select(static x => x.Id)];
    }

    private async Task AssertCoveredAsync()
    {
        Assert.Equal(0, await _store.CountUnfilledAsync(Ct));
        Assert.Equal(0, await CheckAsync(BatchSize, Ct));
    }

    private Task<byte[]> EncryptAsync(Guid id, string email) =>
        _host.Encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(id, Tenant), Ct);

    private async Task<string> ReadAsync(Guid id)
    {
        using var email = await _host.Encryptor.DecryptAsync(await _store.ReadEnvelopeAsync(id, Ct), CreateContext(id, Tenant), Ct);
        return Encoding.UTF8.GetString(email.Span);
    }

    // Everything below is the code from the guide.
    private static EncryptionContext CreateContext(Guid id, Guid tenantId) =>
        EncryptionContext.Create(tenantId, "profile.email", id.ToString());

    private async Task UpdateAsync(Guid id, Guid tenantId, string email, CancellationToken ct)
    {
        var envelope = await _host.Encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(id, tenantId), ct);
        await _store.UpdateAsync(id, email, envelope, ct);
    }

    private async Task FillAsync(int batchSize, CancellationToken ct)
    {
        while (await _store.ReadUnfilledAsync(batchSize, ct) is { Count: > 0 } batch)
        {
            var results = await _host.Encryptor.EncryptBatchAsync(
                [.. batch.Select(x => new EncryptBatchItem(Encoding.UTF8.GetBytes(x.Email), CreateContext(x.Id, x.TenantId)))], ct);
            for (var i = 0; i < batch.Count; i++)
            {
                var envelope = results[i].Envelope?.ToArray() ?? throw results[i].Error!;

                // If the revision has changed, nothing is written: the application has already saved a newer value.
                await _store.TryFillAsync(batch[i].Id, batch[i].Revision, envelope, ct);
            }
        }
    }

    private async Task<int> CheckAsync(int batchSize, CancellationToken ct)
    {
        var options = new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct };
        var mismatches = 0;
        var last = Guid.Empty; // Not used as a record id.
        while (await _store.ReadPageAsync(last, batchSize, ct) is { Count: > 0 } page)
        {
            await Parallel.ForEachAsync(page, options, async (profile, token) =>
            {
                if (!await IsMatchAsync(profile, token))
                {
                    Interlocked.Increment(ref mismatches);
                    await EncryptAsync(profile, token);
                }
            });
            last = page[^1].Id;
        }

        return mismatches;
    }

    private async Task EncryptAsync(Profile profile, CancellationToken ct)
    {
        var envelope = await _host.Encryptor.EncryptAsync(
            Encoding.UTF8.GetBytes(profile.Email), CreateContext(profile.Id, profile.TenantId), ct);
        await _store.TryFillAsync(profile.Id, profile.Revision, envelope, ct);
    }

    private async Task<bool> IsMatchAsync(Profile profile, CancellationToken ct)
    {
        if (profile.Envelope is null)
        {
            return false;
        }

        using var email = await _host.Encryptor.DecryptAsync(profile.Envelope, CreateContext(profile.Id, profile.TenantId), ct);
        return email.Span.SequenceEqual(Encoding.UTF8.GetBytes(profile.Email));
    }
}
