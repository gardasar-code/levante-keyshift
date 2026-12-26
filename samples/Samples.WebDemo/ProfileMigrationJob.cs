using System.Data.Common;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>Moves the records to the current write route, as docs/operations/migration.md describes.</summary>
/// <remarks>
/// Every instance of the application runs the job. This is safe, because each save compares the revision, but it repeats the
/// same KMS calls. Turn the job on in one instance only, or move it to a separate process with its own KMS role.
/// </remarks>
internal sealed partial class ProfileMigrationJob(
    ProfileRepository repository,
    IEnvelopeMigrator migrator,
    IOptions<MigrationJobOptions> options,
    TimeProvider time,
    ILogger<ProfileMigrationJob> logger) : BackgroundService
{
    private readonly MigrationJobOptions _options = options.Value;

    /// <summary>Goes over every record once.</summary>
    /// <remarks>
    /// The migration is finished when a full pass moves nothing and has no failures, see "Is the migration finished" in the guide.
    /// </remarks>
    public async Task<MigrationPass> RunPassAsync(CancellationToken cancellationToken)
    {
        var pass = new MigrationPass();
        var after = Guid.Empty;
        while (await repository.ReadPageAsync(after, _options.BatchSize, cancellationToken) is { Count: > 0 } page)
        {
            pass.Read += page.Count;
            after = page[^1].Id;
            await MovePageAsync(page, pass, cancellationToken);
        }

        return pass;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            LogDisabled(logger);
            return;
        }

        while (true)
        {
            var delay = _options.IdleDelay;
            try
            {
                var pass = await RunPassAsync(stoppingToken);
                LogPass(logger, pass.Read, pass.Moved, pass.Conflicts, pass.Failed);
            }
            catch (DbException error)
            {
                // An unhandled exception here would stop the whole application. Progress is in the data, so start over.
                LogDatabaseError(logger, error);
                delay = _options.RetryDelay;
            }

            // A pass over records that are already on the write route reads the table but does not call the KMS.
            await Task.Delay(delay, time, stoppingToken);
        }
    }

    /// <summary>Repeats the conflicts and the temporary failures until every record of the page is moved or has failed.</summary>
    private async Task MovePageAsync(List<StoredProfile> records, MigrationPass pass, CancellationToken cancellationToken)
    {
        while (records.Count > 0)
        {
            // 128 envelopes of at most 1 KiB of data each are far below the limit of 32 MiB per batch.
            var results = await migrator.MigrateBatchAsync(
                [.. records.Select(static x => new EnvelopeBatchItem(x.Envelope, ProfileService.CreateContext(x.TenantId, x.Id)))],
                cancellationToken);
            var repeat = new List<Guid>();
            KeyshiftException? transient = null;
            for (var i = 0; i < results.Count; i++)
            {
                var (record, item) = (records[i], results[i]);
                if (!item.IsSuccess)
                {
                    if (item.Error.IsTransient)
                    {
                        transient = item.Error;
                        repeat.Add(record.Id);
                    }
                    else
                    {
                        // The record stays where it is and is tried again in the next pass. The others go on.
                        pass.Failed++;
                        LogRecordFailed(logger, record.Id, item.Error.Code);
                    }
                }
                else if (item.Result.Value.Action != MigrationAction.Unchanged)
                {
                    if (await repository.TryReplaceAsync(
                        record.Id, record.Revision, item.Result.Value.Envelope, cancellationToken))
                    {
                        pass.Moved++;
                    }
                    else
                    {
                        // The application has written a newer value. Take that one, never overwrite it.
                        pass.Conflicts++;
                        repeat.Add(record.Id);
                    }
                }
            }

            if (transient is not null)
            {
                // The page waits until the KMS is back: going on would only repeat the same error for the whole table.
                LogPaused(logger, transient.Code, _options.RetryDelay);
                await Task.Delay(_options.RetryDelay, time, cancellationToken);
            }

            records = repeat.Count == 0 ? [] : await repository.ReadManyAsync([.. repeat], cancellationToken);
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "The migration job is turned off.")]
    private static partial void LogDisabled(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Migration pass: {Read} records read, {Moved} moved, {Conflicts} conflicts repeated, {Failed} failed.")]
    private static partial void LogPass(ILogger logger, int read, int moved, int conflicts, int failed);

    [LoggerMessage(Level = LogLevel.Error, Message = "Profile {Id} was not moved: {Code}.")]
    private static partial void LogRecordFailed(ILogger logger, Guid id, KeyshiftErrorCode code);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The migration is paused for {Delay}: {Code}.")]
    private static partial void LogPaused(ILogger logger, KeyshiftErrorCode code, TimeSpan delay);

    [LoggerMessage(Level = LogLevel.Error, Message = "The migration pass was interrupted by a database error.")]
    private static partial void LogDatabaseError(ILogger logger, Exception exception);
}

internal sealed class MigrationJobOptions
{
    /// <summary>Set to <see langword="false"/> to turn the job off, for example before a rollback.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Records in one batch, at most <see cref="EnvelopeBatch.MaxCount"/>.</summary>
    public int BatchSize { get; set; } = EnvelopeBatch.MaxCount;

    /// <summary>Pause between two passes over the table.</summary>
    public TimeSpan IdleDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Pause after a temporary failure of the KMS or a failure of the database.</summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(30);
}

/// <summary>Counters of one pass.</summary>
internal sealed class MigrationPass
{
    public int Read { get; set; }

    public int Moved { get; set; }

    public int Conflicts { get; set; }

    public int Failed { get; set; }
}
