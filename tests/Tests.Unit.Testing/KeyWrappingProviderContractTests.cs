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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Detect_Violation_When_Batch_Is_Not_Implemented_Or_Reordered(bool isImplemented)
    {
        var inner = new InMemoryKeyWrappingProvider("batch").AddKey("key");
        IKeyWrappingProvider provider = isImplemented ? new ReorderingProvider(inner) : new ForgetfulWrapper(inner);

        await Assert.ThrowsAsync<ContractViolationException>(() => Contract(provider).VerifyBatchAsync(Ct));
        await Contract(inner).VerifyBatchAsync(Ct);
    }

    /// <summary>Both directions ignore the binding, so a batch alone does not show the mistake.</summary>
    [Fact]
    public async Task Should_Detect_Violation_When_Batch_Ignores_Binding()
    {
        var provider = new UnboundBatchProvider(new InMemoryKeyWrappingProvider("batch").AddKey("key"));

        await Assert.ThrowsAsync<ContractViolationException>(() => Contract(provider).VerifyBatchAsync(Ct));
    }

    private static KeyWrappingProviderContract Contract(IKeyWrappingProvider provider) => new(provider, "key", "missing");

    /// <summary>Forwards the capabilities but not the batch interface.</summary>
    private class ForgetfulWrapper(IKeyWrappingProvider inner) : IKeyWrappingProvider
    {
        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => inner.Capabilities;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
    }

    private sealed class UnboundBatchProvider(InMemoryKeyWrappingProvider inner) : ForgetfulWrapper(inner), IBatchKeyWrappingProvider
    {
        private readonly InMemoryKeyWrappingProvider _inner = inner;

        public Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
            string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken) =>
            _inner.WrapBatchAsync(keyId, [.. items.Select(static x => x with { Binding = default })], cancellationToken);

        public Task<IReadOnlyList<KeyshiftException?>> UnwrapBatchAsync(
            string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken) =>
            _inner.UnwrapBatchAsync(keyId, [.. items.Select(static x => x with { Binding = default })], cancellationToken);
    }

    /// <summary>Returns the results of a batch in reverse order.</summary>
    private sealed class ReorderingProvider(InMemoryKeyWrappingProvider inner) : ForgetfulWrapper(inner), IBatchKeyWrappingProvider
    {
        private readonly InMemoryKeyWrappingProvider _inner = inner;

        public async Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
            string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken) =>
            [.. (await _inner.WrapBatchAsync(keyId, items, cancellationToken)).Reverse()];

        public Task<IReadOnlyList<KeyshiftException?>> UnwrapBatchAsync(
            string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken) =>
            _inner.UnwrapBatchAsync(keyId, items, cancellationToken);
    }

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
