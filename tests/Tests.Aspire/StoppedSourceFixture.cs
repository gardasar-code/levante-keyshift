using Aspire.Hosting.ApplicationModel;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Migration interrupted halfway: one record is moved, then the source container stops.</summary>
public sealed class StoppedSourceFixture(StandFixture stand) : IAsyncLifetime
{
    internal static readonly byte[] Plaintext = [1, 2, 3];

    private readonly Dictionary<string, InterruptedMigration> _migrations = [];

    internal InterruptedMigration this[string source] => _migrations[source];

    public async ValueTask InitializeAsync()
    {
        foreach (var (source, target) in new[] { ("vault", "openbao"), ("openbao", "vault") })
        {
            _migrations[source] = await InterruptAsync(StandFixture.GetSourceName(source), target);
        }
    }

    public async ValueTask DisposeAsync()
    {
        foreach (var migration in _migrations.Values)
        {
            await migration.Worker.DisposeAsync();
        }
    }

    private async Task<InterruptedMigration> InterruptAsync(string source, string target)
    {
        var ct = TestContext.Current.CancellationToken;
        using var a = await TransitRole.CreateAsync(stand, source, ct);
        using var b = await TransitRole.CreateAsync(stand, target, ct);
        await using var writer = new KeyshiftHost(("kms-a", a.Configure));
        var worker = new KeyshiftHost(("kms-b", b.Configure), ("kms-a", a.Configure));
        var original = await writer.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, ct);
        var moved = await RecordStore.AddAsync(stand.Database, original, ct);
        var waiting = await RecordStore.AddAsync(stand.Database, original, ct);

        // The first record is moved while both servers are up.
        var result = await worker.Migrator.MigrateAsync(original, KeyshiftHost.Context, ct);
        Assert.True(await RecordStore.TryReplaceAsync(stand.Database, moved, 1, result.Envelope, ct));

        var stopped = await stand.App.ResourceCommands.ExecuteCommandAsync(source, KnownResourceCommands.StopCommand, ct);
        Assert.True(stopped.Success);
        await stand.App.ResourceNotifications.WaitForResourceAsync(source, KnownResourceStates.TerminalStates, ct);
        return new InterruptedMigration(worker, moved, waiting, original);
    }
}

/// <param name="Worker">SDK of the job. It worked with both servers before the stop.</param>
/// <param name="Moved">Record saved before the stop.</param>
/// <param name="Waiting">Record the job did not get to.</param>
/// <param name="Original">Envelope both records had at the start.</param>
internal sealed record InterruptedMigration(KeyshiftHost Worker, Guid Moved, Guid Waiting, byte[] Original);
