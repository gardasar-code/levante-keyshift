using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>The minimum for every adapter: the shared checks, with a rotation because the adapter declares Rewrap.</summary>
public sealed class ContractTests
{
    [Fact]
    public async Task Should_Satisfy_Contract_When_Key_Is_Rotated()
    {
        var ct = TestContext.Current.CancellationToken;
        using var stand = new KeyFileStand();

        var contract = new KeyWrappingProviderContract(stand.Provider, KeyFileStand.Key, "missing");
        await contract.VerifyAllAsync(ct);
        await contract.VerifyRewrapAsync(
            _ =>
            {
                stand.Rotate();
                return Task.CompletedTask;
            },
            ct);
    }

    /// <summary>The contract skips the checks of a capability that is not declared.</summary>
    [Fact]
    public void Should_Declare_Rewrap_And_Binding_When_Created()
    {
        using var stand = new KeyFileStand();

        Assert.Equal(ProviderCapabilities.Rewrap | ProviderCapabilities.ContextBinding, stand.Provider.Capabilities);
    }
}
