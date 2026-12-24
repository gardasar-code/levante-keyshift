namespace Levante.Keyshift.Vault;

/// <summary>Limits the number of concurrent operations and the queue length for a single server.</summary>
#pragma warning disable CA1001 // Not disposed: a running operation still returns its slot, and the semaphore holds no native handle.
internal sealed class Bulkhead(int maxConcurrency, int maxQueueLength)
#pragma warning restore CA1001
{
    private readonly SemaphoreSlim _slots = new(maxConcurrency, maxConcurrency);
    private readonly long _capacity = (long)maxConcurrency + maxQueueLength;
    private long _admitted;

    /// <exception cref="KeyshiftOverloadedException">The queue is full.</exception>
    /// <exception cref="OperationCanceledException">The wait was interrupted.</exception>
    public async Task EnterAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _admitted) > _capacity)
        {
            Interlocked.Decrement(ref _admitted);
            throw new KeyshiftOverloadedException("the KMS call queue is full.");
        }

        try
        {
            await _slots.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            Interlocked.Decrement(ref _admitted);
            throw;
        }
    }

    public void Exit()
    {
        _slots.Release();
        Interlocked.Decrement(ref _admitted);
    }
}
