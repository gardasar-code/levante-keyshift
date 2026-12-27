using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared.Vault;

namespace Levante.Keyshift.Tests.Contract;

/// <summary>The Transit adapter passes the same checks against an in-process HTTP server.</summary>
public sealed class VaultProviderContractTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Satisfy_Contract_When_Provider_Is_Vault_Transit(bool contextBinding)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var fixture = await TransitFixture.StartAsync(ct, x =>
        {
            x.EnableRewrap = true;
            x.Keys[0].ContextBinding = contextBinding;
        });

        var contract = new KeyWrappingProviderContract(fixture.Provider, TransitFixture.KeyId, "missing");
        await contract.VerifyAllAsync(ct);
        await contract.VerifyWrapIsRandomizedAsync(ct);
        await contract.VerifyRewrapAsync(
            _ =>
            {
                fixture.Server.RotateKey(TransitFixture.KeyName);
                return Task.CompletedTask;
            },
            ct);
    }
}
