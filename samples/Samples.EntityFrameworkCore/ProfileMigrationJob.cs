using Microsoft.EntityFrameworkCore;

namespace Levante.Keyshift.Samples.EntityFrameworkCore;

/// <summary>
/// Moves the records of all tenants to the current write route. Shows only how the job uses EF Core. Locks, pauses and failures
/// are in the job of the web sample.
/// </summary>
internal sealed class ProfileMigrationJob(IDbContextFactory<ProfileContext> database, IEnvelopeMigrator migrator)
{
    /// <summary>Goes over every record once.</summary>
    /// <returns>Number of moved records.</returns>
    public async Task<int> RunPassAsync(CancellationToken cancellationToken)
    {
        await using var db = await database.CreateDbContextAsync(cancellationToken);
        var moved = 0;
        var after = Guid.Empty;
        while (true)
        {
            var page = await db.Profiles
                .Where(x => x.Id > after)
                .OrderBy(static x => x.Id)
                .Take(EnvelopeBatch.MaxCount)
                .Select(static x => new { x.Id, x.TenantId, x.Version, x.EmailEnvelope })
                .ToListAsync(cancellationToken);
            if (page.Count == 0)
            {
                return moved;
            }

            // The job works with envelopes, so it uses the core and builds the same context as HasEnvelope describes.
            var results = await migrator.MigrateBatchAsync(
                [.. page.Select(static x => new EnvelopeBatchItem(
                    x.EmailEnvelope, EncryptionContext.Create(x.TenantId, ProfileContext.EmailPurpose, x.Id.ToString("D"))))],
                cancellationToken);
            foreach (var (record, item) in page.Zip(results))
            {
                var result = item.IsSuccess ? item.Result.Value : throw item.Error;
                if (result.Action != MigrationAction.Unchanged)
                {
                    // One statement compares the version and saves. Zero rows mean that the application has written a newer value.
                    var envelope = result.Envelope.ToArray();
                    moved += await db.Profiles
                        .Where(x => x.Id == record.Id && x.Version == record.Version)
                        .ExecuteUpdateAsync(x => x.SetProperty(static y => y.EmailEnvelope, envelope), cancellationToken);
                }
            }

            after = page[^1].Id;
        }
    }
}
