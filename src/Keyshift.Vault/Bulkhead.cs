namespace Levante.Keyshift.Vault;

/// <summary>Ограничивает число одновременных операций и длину очереди к одному серверу.</summary>
internal sealed class Bulkhead(int maxConcurrency, int maxQueueLength) : IDisposable
{
    private readonly SemaphoreSlim _slots = new(maxConcurrency, maxConcurrency);
    private readonly long _capacity = (long)maxConcurrency + maxQueueLength;
    private long _admitted;

    /// <exception cref="KeyshiftOverloadedException">Очередь заполнена.</exception>
    /// <exception cref="OperationCanceledException">Ожидание прервано.</exception>
    public async Task EnterAsync(CancellationToken cancellationToken)
    {
        if (Interlocked.Increment(ref _admitted) > _capacity)
        {
            Interlocked.Decrement(ref _admitted);
            throw new KeyshiftOverloadedException("очередь обращений к KMS заполнена.");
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
