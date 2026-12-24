using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed class BulkheadTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Return_Queue_Slot_When_Wait_Is_Canceled()
    {
        var bulkhead = new Bulkhead(1, 1);
        await bulkhead.EnterAsync(Ct);
        for (var i = 0; i < 3; i++)
        {
            using var source = new CancellationTokenSource();
            var canceled = bulkhead.EnterAsync(source.Token);
            await source.CancelAsync();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => canceled);
        }

        var queued = bulkhead.EnterAsync(Ct);
        Assert.False(queued.IsCompleted);
        bulkhead.Exit();

        await queued.WaitAsync(TimeSpan.FromSeconds(30), Ct);
    }
}
