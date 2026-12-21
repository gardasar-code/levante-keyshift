using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Contract;

/// <summary>Оба тестовых KMS проходят общий набор проверок.</summary>
public sealed class FakeProviderContractTests
{
    [Fact]
    public async Task Should_Satisfy_Contract_When_Provider_Supports_All_Capabilities()
    {
        var provider = new InMemoryKeyWrappingProvider("kms-a").AddKey("key");

        await new KeyWrappingProviderContract(provider, "key", "missing").VerifyAllAsync(TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Should_Satisfy_Contract_When_Provider_Is_Minimal()
    {
        var provider = new KeyWrapPaddedProvider("kms-b").AddKey("key");

        await new KeyWrappingProviderContract(provider, "key", "missing").VerifyAllAsync(TestContext.Current.CancellationToken);
    }
}
