using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared.Vault;

namespace Levante.Keyshift.Tests.Contract;

/// <summary>Адаптер Transit проходит те же проверки поверх HTTP-сервера в процессе теста.</summary>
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

        await new KeyWrappingProviderContract(fixture.Provider, TransitFixture.KeyId, "missing").VerifyAllAsync(ct);
    }
}
