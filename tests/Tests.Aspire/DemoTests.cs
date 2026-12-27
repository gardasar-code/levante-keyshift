using Aspire.Hosting.ApplicationModel;

namespace Levante.Keyshift.Tests.Aspire;

public sealed class DemoTests(StandFixture stand)
{
    [Theory]
    [InlineData("demo")]
    [InlineData("entity-demo")]
    [InlineData("search-demo")]
    public async Task Should_Finish_Successfully_When_Demo_Uses_Real_Servers(string demo)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));

        var finished = await stand.App.ResourceNotifications.WaitForResourceAsync(
            demo, static x => KnownResourceStates.TerminalStates.Contains(x.Snapshot.State?.Text), timeout.Token);

        Assert.Equal((KnownResourceStates.Finished, 0), (finished.Snapshot.State?.Text, finished.Snapshot.ExitCode));
    }
}
