using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Contract;

/// <summary>Both test KMSs pass the shared set of checks.</summary>
public sealed class FakeProviderContractTests
{
    [Fact]
    public async Task Should_Satisfy_Contract_When_Provider_Supports_All_Capabilities()
    {
        var provider = new InMemoryKeyWrappingProvider("kms-a").AddKey("key");

        var contract = new KeyWrappingProviderContract(provider, "key", "missing");
        await contract.VerifyAllAsync(TestContext.Current.CancellationToken);
        await contract.VerifyWrapIsRandomizedAsync(TestContext.Current.CancellationToken);
        await contract.VerifyRewrapAsync(
            _ =>
            {
                provider.RotateKey("key");
                return Task.CompletedTask;
            },
            TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Should_Satisfy_Search_Index_Contract_When_Key_Is_Rotated()
    {
        var provider = new InMemoryKeyWrappingProvider("kms-a").AddKey("index").AddKey("other-index");

        await new KeyWrappingProviderContract(provider, "key", "missing").VerifySearchIndexAsync(
            "index",
            "other-index",
            _ =>
            {
                provider.RotateKey("index");
                return Task.CompletedTask;
            },
            TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Should_Satisfy_Contract_When_Provider_Is_Minimal()
    {
        var provider = new KeyWrapPaddedProvider("kms-b").AddKey("key");

        await new KeyWrappingProviderContract(provider, "key", "missing").VerifyAllAsync(TestContext.Current.CancellationToken);
    }
}
