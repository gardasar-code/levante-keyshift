namespace Levante.Keyshift.Tests.Aspire;

[Trait("Acceptance", "T11")]
public sealed class StoppedSourceTests(StandFixture stand, StoppedSourceFixture fixture) : IClassFixture<StoppedSourceFixture>
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Read_Migrated_Record_When_Source_Container_Is_Stopped(string source)
    {
        var migration = fixture[source];
        var record = await RecordStore.ReadAsync(stand.Database, migration.Moved, Ct);

        Assert.Equal(StoppedSourceFixture.Plaintext, await migration.Worker.ReadAsync(record.Envelope, Ct));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Report_Transient_Failure_When_Record_Is_Not_Migrated_Yet(string source)
    {
        var migration = fixture[source];
        var record = await RecordStore.ReadAsync(stand.Database, migration.Waiting, Ct);

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => migration.Worker.ReadAsync(record.Envelope, Ct));

        AssertUnavailable(error);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Not_Change_Record_When_Migration_Continues_Without_Source(string source)
    {
        var migration = fixture[source];
        var record = await RecordStore.ReadAsync(stand.Database, migration.Waiting, Ct);

        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => migration.Worker.Migrator.MigrateAsync(record.Envelope, KeyshiftHost.Context, Ct));

        AssertUnavailable(error);
        Assert.Equal(migration.Original, (await RecordStore.ReadAsync(stand.Database, migration.Waiting, Ct)).Envelope);
    }

    /// <summary>The address of a stopped container either refuses connections or does not answer: it depends on the proxy.</summary>
    private static void AssertUnavailable(KeyProviderException error)
    {
        Assert.Contains(error.Code, new[] { KeyshiftErrorCode.ProviderUnavailable, KeyshiftErrorCode.ProviderTimeout });
        Assert.True(error.IsTransient);
    }
}
