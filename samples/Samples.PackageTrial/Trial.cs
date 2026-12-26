using System.Diagnostics;
using System.Text;

namespace Levante.Keyshift.Samples.PackageTrial;

/// <summary>The checks in the order in which a service lives: first records, daily operation, a failure, a move to another KMS.</summary>
internal sealed class Trial(ProfileStore store, IEnvelopeEncryptor encryptor, Stand stand)
{
    private const int ProfileCount = 400;

    private readonly Guid[] _tenants = [Guid.NewGuid(), Guid.NewGuid()];
    private readonly List<Profile> _profiles = [];
    private int _step;

    /// <summary>For a message about a failure: the checks are printed only when they pass.</summary>
    public int CurrentStep => _step + 1;

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        await store.CreateTableAsync(cancellationToken);
        await Parallel.ForAsync(0, ProfileCount, cancellationToken, async (i, token) =>
        {
            var profile = new Profile(_tenants[i % _tenants.Length], Guid.CreateVersion7());
            await store.AddAsync(profile.TenantId, profile.Id, profile.Email, token);
            lock (_profiles)
            {
                _profiles.Add(profile);
            }
        });
        var records = await store.ReadAllAsync(cancellationToken);
        Require(records.Count == ProfileCount, "Not all profiles are in the database.");
        Require(records.TrueForAll(static x => IsRoutedTo(x, "vault-a")), "A record was not written through Vault.");
        Require(
            records.TrueForAll(static x => x.Envelope.AsSpan().IndexOf(Encoding.UTF8.GetBytes("example.invalid")) < 0),
            "The database contains an email in plaintext.");
        await CheckAllAsync(cancellationToken);
        Pass($"{ProfileCount} profiles of two tenants written through Vault and read. No plaintext in PostgreSQL.");

        await CheckRefusalsAsync(records, cancellationToken);
        Pass("Another tenant, a moved record and a damaged record are refused, the rest of the batch is read.");

        // The other half is written once and never again, like most records: only the migration job can move them.
        await using var load = new Load(store, _profiles[..(ProfileCount / 2)]);
        load.Start();
        await RunUnderLoadAsync(load, cancellationToken);
        await load.StopAsync();

        await CheckAllAsync(cancellationToken);
        Pass("Vault is destroyed with its keys: every profile is read through OpenBao.");
        var counters = load.Counters;
        Console.WriteLine(
            $"All checks passed. Under load: {counters.Writes} writes, {counters.Reads} reads, "
                + $"{counters.TemporaryErrors} temporary errors during the outage, 0 permanent errors, 0 wrong values.");
    }

    private async Task RunUnderLoadAsync(Load load, CancellationToken cancellationToken)
    {
        await load.WaitForProgressAsync(cancellationToken);

        var version = await stand.RotateKeyAsync(cancellationToken);
        Require(version == "2", "The key in Vault was not rotated.");
        await load.WaitForProgressAsync(cancellationToken);
        Pass("Key rotated in Vault: old and new records are read, no request failed.");

        await stand.ReplaceTokenAsync(cancellationToken);
        await load.WaitForProgressAsync(cancellationToken);
        Pass("Token replaced and the old one revoked at once: no request failed.");

        await CheckOutageAsync(load, cancellationToken);

        await stand.SetWriteRouteAsync("openbao-b", cancellationToken);
        await WaitForRouteAsync("openbao-b", cancellationToken);
        // At once, while the load still has records on the old route: both write the same records at the same time.
        var (moved, conflicts) = await MigrateAsync(load, cancellationToken);
        Require(moved >= (ProfileCount / 2) - 1, "The migration job did not move the records that nobody writes.");
        Require(conflicts > 0, "The migration job overwrote a record that had changed.");
        await load.WaitForProgressAsync(cancellationToken);
        Pass(
            $"Write route switched to OpenBao without a restart. The migration job moved {moved} records, the load overwrote the "
                + $"rest. {conflicts} records changed during the job and were not overwritten with old values.");

        await stand.DestroyVaultAsync(cancellationToken);
        await load.WaitForProgressAsync(cancellationToken);
    }

    private async Task CheckRefusalsAsync(List<StoredProfile> records, CancellationToken cancellationToken)
    {
        var first = records[0];
        // Of the same tenant: only the profile id differs.
        var second = records.First(x => x.TenantId == first.TenantId && x.Id != first.Id);
        var ownContext = ProfileStore.CreateContext(first.TenantId, first.Id);
        var otherTenant = _tenants.Single(x => x != first.TenantId);
        var damaged = first.Envelope.ToArray();
        damaged[^1] ^= 1;

        // The KMS checks the context, the SDK checks the data.
        await RequireRefusalAsync(
            KeyshiftErrorCode.ProviderRejected, first.Envelope, ProfileStore.CreateContext(otherTenant, first.Id), "of another tenant");
        await RequireRefusalAsync(KeyshiftErrorCode.ProviderRejected, second.Envelope, ownContext, "moved to another profile");
        await RequireRefusalAsync(KeyshiftErrorCode.AuthenticationFailed, damaged, ownContext, "that is damaged");

        using var batch = await encryptor.DecryptBatchAsync(
            [new(first.Envelope, ownContext), new(damaged, ownContext),
                new(second.Envelope, ProfileStore.CreateContext(second.TenantId, second.Id))],
            cancellationToken);
        Require(IsEmailOf(batch[0], first) && IsEmailOf(batch[2], second), "The batch did not return the emails of its valid records.");
        Require(batch[1].Error?.Code == KeyshiftErrorCode.AuthenticationFailed, "The batch did not refuse a damaged record.");

        bool IsEmailOf(DecryptItemResult item, StoredProfile record) => item.Plaintext is { } plaintext
            && Encoding.UTF8.GetString(plaintext.Span) == _profiles.Single(x => x.Id == record.Id).Email;

        async Task RequireRefusalAsync(KeyshiftErrorCode code, byte[] envelope, EncryptionContext context, string what)
        {
            try
            {
                using var _ = await encryptor.DecryptAsync(envelope, context, cancellationToken);
            }
            catch (KeyshiftException error)
            {
                Require(error.Code == code, $"A record {what} was refused with {error.Code} instead of {code}.");
                return;
            }

            throw new TrialFailedException($"The SDK decrypted a record {what}.");
        }
    }

    private async Task CheckOutageAsync(Load load, CancellationToken cancellationToken)
    {
        var before = load.Counters.TemporaryErrors;
        load.BeginOutage();
        await stand.FreezeVaultAsync(cancellationToken);
        TimeSpan elapsed;
        try
        {
            var startedAt = Stopwatch.GetTimestamp();
            var error = await FindErrorAsync(cancellationToken);
            elapsed = Stopwatch.GetElapsedTime(startedAt);
            Require(
                error is { Code: KeyshiftErrorCode.ProviderTimeout, IsTransient: true },
                $"With Vault frozen the result was not a temporary timeout: {error?.Code}.");
            // OperationTimeout in appsettings.json is 5 seconds.
            Require(
                elapsed > TimeSpan.FromSeconds(4.5) && elapsed < TimeSpan.FromSeconds(10),
                $"With Vault frozen the request took {elapsed.TotalSeconds:F1} s.");
        }
        finally
        {
            await stand.UnfreezeVaultAsync(CancellationToken.None);
        }

        var recoveredAt = Stopwatch.GetTimestamp();
        while (await FindErrorAsync(cancellationToken) is { } error)
        {
            Require(error.IsTransient, $"After the outage there is a permanent error: {error.Code}.");
            Require(Stopwatch.GetElapsedTime(recoveredAt) < TimeSpan.FromSeconds(15), "The SDK did not recover after the outage.");
        }

        load.EndOutage();
        await load.WaitForProgressAsync(cancellationToken);
        Require(load.Counters.TemporaryErrors > before, "The load did not notice the outage.");
        Pass($"Vault frozen: a temporary error after {elapsed.TotalSeconds:F1} s. After it came back the work went on by itself.");
    }

    /// <summary>One write that does not touch the database.</summary>
    private async Task<KeyshiftException?> FindErrorAsync(CancellationToken cancellationToken)
    {
        try
        {
            await encryptor.EncryptAsync("probe"u8.ToArray(), CreateProbeContext(), cancellationToken);
            return null;
        }
        catch (KeyshiftException error)
        {
            return error;
        }
    }

    private async Task WaitForRouteAsync(string providerId, CancellationToken cancellationToken)
    {
        var startedAt = Stopwatch.GetTimestamp();
        while (EnvelopeFormat.ReadUnverifiedRoute(
            await encryptor.EncryptAsync("probe"u8.ToArray(), CreateProbeContext(), cancellationToken)).ProviderId != providerId)
        {
            Require(Stopwatch.GetElapsedTime(startedAt) < TimeSpan.FromSeconds(20), "The new write route was not applied.");
            await Task.Delay(TimeSpan.FromMilliseconds(100), cancellationToken);
        }
    }

    /// <summary>Passes until nothing is left on the old route. The load changes records meanwhile.</summary>
    private async Task<(int Moved, int Conflicts)> MigrateAsync(Load load, CancellationToken cancellationToken)
    {
        // The first pass certainly meets a record that has changed after the job read it.
        var records = await store.ReadAllAsync(cancellationToken);
        var changed = _profiles[^1];
        var email = Profile.CreateEmail(changed.Id, 1);
        await store.UpdateAsync(changed.TenantId, changed.Id, email, cancellationToken);
        changed.Email = email;
        var (moved, conflicts) = await store.MigrateAsync(records, cancellationToken);

        // A worker may have encrypted through Vault before the switch and not have saved the record yet.
        await load.WaitForEveryWorkerAsync(cancellationToken);
        for (var pass = 1; pass <= 10; pass++)
        {
            var result = await store.MigrateAsync(await store.ReadAllAsync(cancellationToken), cancellationToken);
            moved += result.Moved;
            conflicts += result.Conflicts;
            if ((await store.ReadAllAsync(cancellationToken)).TrueForAll(static x => IsRoutedTo(x, "openbao-b")))
            {
                return (moved, conflicts);
            }
        }

        throw new TrialFailedException("After 10 passes there are still records on the old route.");
    }

    private async Task CheckAllAsync(CancellationToken cancellationToken)
    {
        foreach (var profile in _profiles)
        {
            var email = await store.ReadAsync(profile.TenantId, profile.Id, cancellationToken);
            Require(email == profile.Email, "The value read is not the value written.");
        }
    }

    private void Pass(string text) => Console.WriteLine($"{++_step}. {text}");

    private EncryptionContext CreateProbeContext() => ProfileStore.CreateContext(_tenants[0], Guid.Empty);

    private static bool IsRoutedTo(StoredProfile record, string providerId) =>
        EnvelopeFormat.ReadUnverifiedRoute(record.Envelope).ProviderId == providerId;

    private static void Require(bool condition, string error)
    {
        if (!condition)
        {
            throw new TrialFailedException(error);
        }
    }
}
