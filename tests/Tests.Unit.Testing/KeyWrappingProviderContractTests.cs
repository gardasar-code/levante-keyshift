using Levante.Keyshift.Testing;

namespace Levante.Keyshift.Tests.Unit.Testing;

/// <summary>Contract tests must detect violations, otherwise their passing means nothing.</summary>
public sealed class KeyWrappingProviderContractTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Detect_Violation_When_Key_Is_Stored_In_Clear()
    {
        await Assert.ThrowsAsync<ContractViolationException>(() => Contract(new BrokenProvider()).VerifyRoundTripAsync(Ct));
    }

    [Fact]
    public async Task Should_Detect_Violation_When_Tampering_Or_Cancellation_Is_Ignored()
    {
        var contract = Contract(new BrokenProvider());

        await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyTamperedKeyIsRejectedAsync(Ct));
        await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyUnknownKeyIsRejectedAsync(Ct));
        await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyContextBindingAsync(Ct));
        await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyRewrapAsync(Ct));
        await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyCancellationAsync(Ct));
    }

    private static KeyWrappingProviderContract Contract(IKeyWrappingProvider provider) => new(provider, "key", "missing");

    /// <summary>Keeps the key in the clear, does not check the name, binding or cancellation, always changes the wrap.</summary>
    private sealed class BrokenProvider : IKeyWrappingProvider
    {
        public string ProviderId => "broken";

        public ProviderCapabilities Capabilities => ProviderCapabilities.Rewrap | ProviderCapabilities.ContextBinding;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken)
        {
            var result = new byte[32];
            dataKey.Read(result, static (bytes, target) => bytes.CopyTo(target));
            return Task.FromResult(result);
        }

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken)
        {
            destination.Import(wrappedKey.Span);
            return Task.CompletedTask;
        }

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken) =>
            Task.FromResult(RewrapResult.Changed(wrappedKey));
    }
}
