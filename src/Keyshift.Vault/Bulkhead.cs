namespace Levante.Keyshift.Vault;

/// <summary>Limits the number of concurrent operations and the queue length for a single server.</summary>
internal sealed class Bulkhead(int maxConcurrency, int maxQueueLength) : IDisposable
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

    public void Dispose() => _slots.Dispose();
}
