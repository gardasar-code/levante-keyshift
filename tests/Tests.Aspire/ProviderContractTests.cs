using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Aspire;

public sealed class ProviderContractTests(StandFixture stand)
{
    [Theory]
    [InlineData("vault", true)]
    [InlineData("vault", false)]
    [InlineData("openbao", true)]
    [InlineData("openbao", false)]
    public async Task Should_Satisfy_Contract_When_Server_Is_Real(string server, bool contextBinding)
    {
        var ct = TestContext.Current.CancellationToken;
        using var role = await TransitRole.CreateAsync(stand, server, ct, contextBinding, operations: ["encrypt", "decrypt", "rewrap"]);
        await using var host = new KeyshiftHost(("kms", role.ConfigureForMigration));

        var contract = new KeyWrappingProviderContract(host.Provider, TransitRole.KeyId, "missing");
        await contract.VerifyAllAsync(ct);
        await contract.VerifyWrapIsRandomizedAsync(ct);
        await contract.VerifyRewrapAsync(x => role.Admin.RotateKeyAsync(role.KeyName, x), ct);
    }
}
