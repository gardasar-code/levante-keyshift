using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>Moves the records to the current write route, as docs/operations/migration.md describes.</summary>
/// <remarks>
/// Every instance of the application has the job, but only one runs a pass at a time. All of them need the same policy: an
/// instance with the old one would move the records back.
/// </remarks>
internal sealed partial class ProfileMigrationJob(
    ProfileRepository repository,
    IEnvelopeMigrator migrator,
    IConfiguration configuration,
    IOptions<MigrationJobOptions> options,
    TimeProvider time,
    ILogger<ProfileMigrationJob> logger) : BackgroundService
{
    /// <summary>Attempts for one page. After them its remaining records wait for the next pass.</summary>
    private const int MaxAttempts = 3;

    private static readonly TimeSpan MaxDelay = TimeSpan.FromMinutes(15);

    private readonly MigrationJobOptions _options = options.Value;

    /// <summary>Goes over every record once.</summary>
    /// <returns><see langword="null"/> if another instance is doing it now.</returns>
    public async Task<MigrationPass?> RunPassAsync(CancellationToken cancellationToken)
    {
        var pass = new MigrationPass();
        return await repository.TryRunExclusivelyAsync(RunAsync, cancellationToken) ? pass : null;

        async Task RunAsync()
        {
            var after = Guid.Empty;
            while (await repository.ReadPageAsync(after, _options.BatchSize, cancellationToken) is { Count: > 0 } page)
            {
                pass.Read += page.Count;
                after = page[^1].Id;
                await MovePageAsync(page, pass, cancellationToken);
            }
        }
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!_options.Enabled)
        {
            LogDisabled(logger);
            return;
        }

        var delay = _options.IdleDelay;
        while (true)
        {
            // Taken before the pass, so a change during the pass is not missed.
            var change = configuration.GetReloadToken();
            var wait = _options.RetryDelay;
            try
            {
                if (await RunPassAsync(stoppingToken) is { } pass)
                {
                    wait = delay = GetDelay(pass, delay);
                }
                else
                {
                    // The delay stays as it was: another instance at work does not mean that the records can be moved now.
                    LogSkipped(logger);
                    wait = _options.IdleDelay;
                }
            }
#pragma warning disable CA1031 // An unhandled exception here would stop the whole application, for example when PostgreSQL restarts.
            catch (Exception error) when (!stoppingToken.IsCancellationRequested)
#pragma warning restore CA1031
            {
                // Progress is in the data, so the next pass starts from the beginning.
                LogInterrupted(logger, error);
            }

            if (await WaitAsync(wait, change, stoppingToken))
            {
                // The SDK reloads its policy on the same notification, possibly after this line. The other instances need time too.
                await Task.Delay(_options.IdleDelay, time, stoppingToken);
                delay = _options.IdleDelay;
            }
        }
    }

    /// <summary>
    /// After a clean pass there is nothing to do until the policy changes. With <c>EnableRewrap</c> another pass would call the KMS
    /// for every record again. A new version of the KMS key is not visible here: restart the application after a rotation.
    /// </summary>
    private TimeSpan GetDelay(MigrationPass pass, TimeSpan previous)
    {
        LogPass(logger, pass.Read, pass.Moved, pass.Conflicts, pass.Failed, pass.Deferred);
        if (pass.IsClean)
        {
            LogWaiting(logger);
            return Timeout.InfiniteTimeSpan;
        }

        // Records that fail in every pass must not keep the KMS busy.
        if (pass.Moved > 0)
        {
            return _options.IdleDelay;
        }

        var longest = _options.IdleDelay > MaxDelay ? _options.IdleDelay : MaxDelay;
        return previous * 2 < longest ? previous * 2 : longest;
    }

    /// <returns><see langword="true"/> if the configuration was reloaded before the delay ended.</returns>
    private async Task<bool> WaitAsync(TimeSpan delay, IChangeToken change, CancellationToken stoppingToken)
    {
        using var wake = CancellationTokenSource.CreateLinkedTokenSource(stoppingToken);
        using var registration = change.RegisterChangeCallback(static x => ((CancellationTokenSource)x!).Cancel(), wake);
        try
        {
            await Task.Delay(delay, time, wake.Token);
            return false;
        }
        catch (OperationCanceledException) when (!stoppingToken.IsCancellationRequested)
        {
            return true;
        }
    }

    private async Task MovePageAsync(List<StoredProfile> page, MigrationPass pass, CancellationToken cancellationToken)
    {
        var failed = new Dictionary<KeyshiftErrorCode, List<Guid>>();
        var records = page;
        for (var attempt = 1; records.Count > 0; attempt++)
        {
            var (repeat, transient) = await MoveAsync(records, failed, pass, cancellationToken);
            if (attempt == MaxAttempts)
            {
                // One KMS that is down must not hold up the records of the others.
                pass.Deferred += repeat.Count;
                break;
            }

            if (transient is { } code)
            {
                LogPaused(logger, code, _options.RetryDelay);
                await Task.Delay(_options.RetryDelay, time, cancellationToken);
            }

            records = repeat.Count == 0 ? [] : await repository.ReadManyAsync([.. repeat], cancellationToken);
        }

        foreach (var (code, ids) in failed)
        {
            pass.Failed += ids.Count;
            LogFailed(logger, ids.Count, code, ids[0]);
            if (ids.Count == page.Count)
            {
                // Not a damaged record but a lost permission or a wrong policy: the next page will most likely fail as well.
                await Task.Delay(_options.RetryDelay, time, cancellationToken);
            }
        }
    }

    /// <summary>One batch. The records with a permanent error stay as they are and go to <paramref name="failed"/>.</summary>
    /// <returns>Records to repeat, and the code of a temporary failure if there was one.</returns>
    private async Task<(List<Guid> Repeat, KeyshiftErrorCode? Transient)> MoveAsync(
        List<StoredProfile> records,
        Dictionary<KeyshiftErrorCode, List<Guid>> failed,
        MigrationPass pass,
        CancellationToken cancellationToken)
    {
        // 128 envelopes of at most 1 KiB of data each are far below the limit of 32 MiB per batch.
        var results = await migrator.MigrateBatchAsync(
            [.. records.Select(static x => new EnvelopeBatchItem(x.Envelope, ProfileService.CreateContext(x.TenantId, x.Id)))],
            cancellationToken);
        var repeat = new List<Guid>();
        KeyshiftErrorCode? transient = null;
        for (var i = 0; i < results.Count; i++)
        {
            var (record, item) = (records[i], results[i]);
            if (!item.IsSuccess)
            {
                if (item.Error.IsTransient)
                {
                    transient = item.Error.Code;
                    repeat.Add(record.Id);
                    continue;
                }

                if (!failed.TryGetValue(item.Error.Code, out var ids))
                {
                    failed.Add(item.Error.Code, ids = []);
                }

                ids.Add(record.Id);
                LogRecordFailed(logger, record.Id, item.Error.Code);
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
                    // The application has written a newer value or deleted the record. Read it again, never overwrite it.
                    pass.Conflicts++;
                    repeat.Add(record.Id);
                }
            }
        }

        return (repeat, transient);
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "The migration job is turned off.")]
    private static partial void LogDisabled(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Information,
        Message = "Migration pass: {Read} records read, {Moved} moved, {Conflicts} conflicts, {Failed} failed, {Deferred} deferred.")]
    private static partial void LogPass(ILogger logger, int read, int moved, int conflicts, int failed, int deferred);

    [LoggerMessage(Level = LogLevel.Information, Message = "Nothing to move. The job waits for a change of the configuration.")]
    private static partial void LogWaiting(ILogger logger);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Another instance is running a migration pass.")]
    private static partial void LogSkipped(ILogger logger);

    [LoggerMessage(
        Level = LogLevel.Error,
        Message = "{Count} profiles of one page were not moved: {Code}. The first one is {Id}, the Debug level lists all.")]
    private static partial void LogFailed(ILogger logger, int count, KeyshiftErrorCode code, Guid id);

    [LoggerMessage(Level = LogLevel.Debug, Message = "Profile {Id} was not moved: {Code}.")]
    private static partial void LogRecordFailed(ILogger logger, Guid id, KeyshiftErrorCode code);

    [LoggerMessage(Level = LogLevel.Warning, Message = "The migration is paused for {Delay}: {Code}.")]
    private static partial void LogPaused(ILogger logger, KeyshiftErrorCode code, TimeSpan delay);

    [LoggerMessage(Level = LogLevel.Error, Message = "The migration pass was interrupted.")]
    private static partial void LogInterrupted(ILogger logger, Exception exception);
}

internal sealed class MigrationJobOptions
{
    /// <summary>Set to <see langword="false"/> to turn the job off, for example before a rollback. Read at startup.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Records in one batch, at most <see cref="EnvelopeBatch.MaxCount"/>.</summary>
    public int BatchSize { get; set; } = EnvelopeBatch.MaxCount;

    /// <summary>
    /// Pause after a pass that was not clean and after a change of the configuration. It doubles while passes move nothing.
    /// </summary>
    public TimeSpan IdleDelay { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Pause after a temporary failure of the KMS, a page that failed as a whole or a failure of the database.</summary>
    public TimeSpan RetryDelay { get; set; } = TimeSpan.FromSeconds(30);
}

/// <summary>Counters of one pass.</summary>
internal sealed class MigrationPass
{
    public int Read { get; set; }

    public int Moved { get; set; }

    /// <summary>Saves refused because the record had changed. Such a record is read and migrated again.</summary>
    public int Conflicts { get; set; }

    /// <summary>Records with a permanent error.</summary>
    public int Failed { get; set; }

    /// <summary>Records left for the next pass after temporary failures or repeated conflicts.</summary>
    public int Deferred { get; set; }

    public bool IsClean => (Moved, Conflicts, Failed, Deferred) == (0, 0, 0, 0);
}
