namespace Levante.Keyshift.Samples.PackageTrial;

/// <summary>
/// Reads and writes that go on during the whole trial, like the traffic of an application. A read of a wrong value and a
/// permanent error always fail the trial, a temporary error only outside an announced outage.
/// </summary>
internal sealed class Load(ProfileStore store, IReadOnlyList<Profile> profiles) : IAsyncDisposable
{
    private const int Workers = 8;

    private readonly CancellationTokenSource _stop = new();
    private readonly int[] _rounds = new int[Workers];
    private Task[] _workers = [];
    private Exception? _failure;
    private int _reads;
    private int _writes;
    private int _temporaryErrors;
    private volatile bool _isOutage;

    public (int Reads, int Writes, int TemporaryErrors) Counters => (_reads, _writes, _temporaryErrors);

    public void Start() => _workers =
    [
        // A profile belongs to one worker, so the worker knows the last value that was saved.
        .. Enumerable.Range(0, Workers).Select(x => Task.Run(() => RunAsync(x, [.. profiles.Where((_, i) => i % Workers == x)]))),
    ];

    /// <summary>From now on temporary errors are expected.</summary>
    public void BeginOutage() => _isOutage = true;

    /// <summary>Requests that began before this call may still fail.</summary>
    public void EndOutage() => _isOutage = false;

    /// <summary>Waits until every kind of request has succeeded several times after this call.</summary>
    public async Task WaitForProgressAsync(CancellationToken cancellationToken)
    {
        var (reads, writes) = (_reads + 200, _writes + 200);
        while (_reads < reads || _writes < writes)
        {
            ThrowIfFailed();
            await Task.Delay(TimeSpan.FromMilliseconds(50), cancellationToken);
        }
    }

    /// <summary>Waits until every worker has finished what it was doing at the time of this call.</summary>
    public async Task WaitForEveryWorkerAsync(CancellationToken cancellationToken)
    {
        var rounds = _rounds.ToArray();
        while (rounds.Where((x, i) => Volatile.Read(ref _rounds[i]) == x).Any())
        {
            ThrowIfFailed();
            await Task.Delay(TimeSpan.FromMilliseconds(20), cancellationToken);
        }
    }

    public async Task StopAsync()
    {
        await _stop.CancelAsync();
        await Task.WhenAll(_workers);
        ThrowIfFailed();
    }

    /// <summary>Does not throw, so an error that ended the trial is not replaced.</summary>
    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        await Task.WhenAll(_workers);
        _stop.Dispose();
    }

    private void ThrowIfFailed()
    {
        if (Volatile.Read(ref _failure) is { } failure)
        {
            throw new TrialFailedException($"A request of the load failed. {Program.Describe(failure)}");
        }
    }

    private async Task RunAsync(int worker, Profile[] own)
    {
        for (var i = 0; !_stop.IsCancellationRequested && Volatile.Read(ref _failure) is null; i++)
        {
            var profile = own[i % own.Length];
            var isExpected = _isOutage;
            try
            {
                // Reads what the previous round wrote: if the migration job overwrote it with an older value, this is noticed here.
                if (await store.ReadAsync(profile.TenantId, profile.Id, CancellationToken.None) != profile.Email)
                {
                    throw new TrialFailedException("The value read is not the value written.");
                }

                Interlocked.Increment(ref _reads);

                var email = Profile.CreateEmail(profile.Id, i);
                await store.UpdateAsync(profile.TenantId, profile.Id, email, CancellationToken.None);
                profile.Email = email;
                Interlocked.Increment(ref _writes);
            }
            catch (KeyshiftException error) when (error.IsTransient && (isExpected || _isOutage))
            {
                Interlocked.Increment(ref _temporaryErrors);
            }
#pragma warning disable CA1031 // Any other error ends the trial, the main thread reports it.
            catch (Exception error)
#pragma warning restore CA1031
            {
                Interlocked.CompareExchange(ref _failure, error, null);
            }

            Interlocked.Increment(ref _rounds[worker]);
        }
    }
}

internal sealed class Profile(Guid tenantId, Guid id)
{
    public Guid TenantId => tenantId;

    public Guid Id => id;

    /// <summary>The last value that was saved.</summary>
    public string Email { get; set; } = CreateEmail(id, -1);

    public static string CreateEmail(Guid id, int number) => $"{id:N}-{number}@example.invalid";
}
