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

    [Theory]
    [InlineData("", null)]
    [InlineData("undeclared", null)]
    [InlineData("unimplemented", "not implemented")]
    [InlineData("random", "equal digests")]
    [InlineData("truncated", "different digests")]
    [InlineData("plain", "digest itself")]
    [InlineData("shared", "different keys")]
    [InlineData("address", "different addresses")]
    [InlineData("positional", "depend on the batch")]
    [InlineData("short", "32 bytes")]
    [InlineData("unknown", "unknown key")]
    [InlineData("latest", "rotation of the key")]
    public async Task Should_Detect_Violation_When_Search_Index_Is_Not_Stable(string violation, string? message)
    {
        var inner = new InMemoryKeyWrappingProvider("index").AddKey("index").AddKey("other");
        IKeyWrappingProvider provider = violation == "unimplemented"
            ? new ForgetfulWrapper(inner)
            : new BrokenIndexProvider(inner, violation);
        var isRotated = false;
        Task VerifyAsync() => Contract(provider).VerifySearchIndexAsync(
            "index",
            "other",
            _ =>
            {
                isRotated = true;
                (provider as BrokenIndexProvider)?.Rotate();
                return Task.CompletedTask;
            },
            Ct);

        if (message is null)
        {
            await VerifyAsync();
            Assert.Equal(violation.Length == 0, isRotated);
            return;
        }

        var error = await Assert.ThrowsAsync<ContractViolationException>(VerifyAsync);
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
    }

    /// <summary>Without a binding migration does not unwrap the new wrapped key, so only the contract can notice the loss.</summary>
    [Theory]
    [InlineData("lost", "changed the data key")]
    [InlineData("unreadable", "cannot be unwrapped")]
    [InlineData("empty", "length")]
    [InlineData("skipped", "must change after a rotation")]
    [InlineData("repeated", "must not change")]
    [InlineData("unbound", "foreign binding")]
    public async Task Should_Detect_Violation_When_Rotation_Breaks_Wrapped_Key(string violation, string message)
    {
        var inner = new InMemoryKeyWrappingProvider("rewrap").AddKey("key");
        var contract = Contract(new BrokenRewrapProvider(inner, violation));
        if (violation != "repeated")
        {
            // Without a rotation such an adapter looks correct.
            await contract.VerifyRewrapAsync(Ct);
        }

        var error = await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyRewrapAsync(Rotate, Ct));
        Assert.Contains(message, error.Message, StringComparison.Ordinal);

        Task Rotate(CancellationToken cancellationToken)
        {
            inner.RotateKey("key");
            return Task.CompletedTask;
        }
    }

    /// <summary>Records stay readable, but the old version can never be retired.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Detect_Violation_When_New_Wraps_Use_Old_Version_After_Rotation(bool isBatchOnly)
    {
        var inner = new InMemoryKeyWrappingProvider("stale").AddKey("key");
        var contract = Contract(new RepeatingProvider(inner, isBatchOnly));
        await contract.VerifyRewrapAsync(Ct);

        var error = await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyRewrapAsync(
            _ =>
            {
                inner.RotateKey("key");
                return Task.CompletedTask;
            },
            Ct));

        Assert.Contains("latest key version", error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Detect_Violation_When_Two_Wraps_Are_The_Same(bool isBatchOnly)
    {
        var inner = new InMemoryKeyWrappingProvider("fixed").AddKey("key");

        await Assert.ThrowsAsync<ContractViolationException>(
            () => Contract(new RepeatingProvider(inner, isBatchOnly)).VerifyWrapIsRandomizedAsync(Ct));
        await Contract(inner).VerifyWrapIsRandomizedAsync(Ct);
    }

    /// <summary>The core never repeats a key object in a batch, so an adapter may match items by it.</summary>
    [Fact]
    public async Task Should_Accept_Adapter_When_It_Matches_Batch_Items_By_Key_Object()
    {
        var inner = new InMemoryKeyWrappingProvider("matching").AddKey("key");
        var contract = Contract(new MatchingProvider(inner));

        await contract.VerifyWrapIsRandomizedAsync(Ct);
        await contract.VerifyRewrapAsync(
            _ =>
            {
                inner.RotateKey("key");
                return Task.CompletedTask;
            },
            Ct);
    }

    /// <summary>AES Key Wrap always gives the same result and is valid, so the check is not a part of the common ones.</summary>
    [Fact]
    public async Task Should_Accept_Deterministic_Wrap_When_Randomness_Is_Not_Asked_For()
    {
        var contract = Contract(new KeyWrapPaddedProvider("minimal").AddKey("key"));

        await contract.VerifyAllAsync(Ct);
        await Assert.ThrowsAsync<ContractViolationException>(() => contract.VerifyWrapIsRandomizedAsync(Ct));
    }

    [Fact]
    public async Task Should_Not_Rotate_When_Rewrap_Is_Not_Declared()
    {
        var provider = new KeyWrapPaddedProvider("minimal").AddKey("key");

        await Contract(provider).VerifyRewrapAsync(static _ => throw new InvalidOperationException("rotated"), Ct);
    }

    [Theory]
    [InlineData("unwrap")]
    [InlineData("rewrap")]
    public async Task Should_Detect_Violation_When_Only_One_Operation_Ignores_Cancellation(string operation)
    {
        var provider = new UncancelableProvider(new InMemoryKeyWrappingProvider("cancel").AddKey("key"), operation);

        await Assert.ThrowsAsync<ContractViolationException>(() => Contract(provider).VerifyCancellationAsync(Ct));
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

    /// <summary>Correct until the key is rotated, except for <c>repeated</c>, which always returns a new wrapped key.</summary>
    private sealed class BrokenRewrapProvider(InMemoryKeyWrappingProvider inner, string violation) : IKeyWrappingProvider
    {
        private static readonly byte[] AnyBinding = new byte[32];

        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => violation == "unbound"
            ? ProviderCapabilities.Rewrap | ProviderCapabilities.ContextBinding
            : ProviderCapabilities.Rewrap;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.WrapAsync(dataKey, context, cancellationToken);

        public async Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken)
        {
            try
            {
                await inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
            }
            catch (KeyProviderException) when (violation == "unbound")
            {
                await inner.UnwrapAsync(wrappedKey, destination, context with { Binding = AnyBinding }, cancellationToken);
            }
        }

        public async Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
        {
            var result = await inner.RewrapAsync(wrappedKey, context, cancellationToken);
            if (!result.IsChanged && violation != "repeated")
            {
                return result;
            }

            using var other = SecretKey.Generate();
            using var same = SecretKey.CreateEmpty();
            await inner.UnwrapAsync(wrappedKey, same, context, cancellationToken);
            return violation switch
            {
                "lost" => RewrapResult.Changed(await inner.WrapAsync(other, context, cancellationToken)),
                "unreadable" => RewrapResult.Changed(new byte[64]),
                "empty" => RewrapResult.Changed(default),
                "skipped" => RewrapResult.Unchanged,
                "repeated" => RewrapResult.Changed(await inner.WrapAsync(same, context, cancellationToken)),
                _ => RewrapResult.Changed(await inner.WrapAsync(same, context with { Binding = AnyBinding }, cancellationToken)),
            };
        }
    }

    private sealed class UncancelableProvider(InMemoryKeyWrappingProvider inner, string operation) : IKeyWrappingProvider
    {
        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => ProviderCapabilities.Rewrap;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, operation == "unwrap" ? CancellationToken.None : cancellationToken);

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.RewrapAsync(wrappedKey, context, operation == "rewrap" ? CancellationToken.None : cancellationToken);
    }

    private sealed class UnboundBatchProvider(InMemoryKeyWrappingProvider inner) : ForgetfulWrapper(inner), IBatchKeyWrappingProvider
    {
        private readonly InMemoryKeyWrappingProvider _inner = inner;

        public Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
            string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken) =>
            _inner.WrapBatchAsync(keyId, [.. items.Select(static x => x with { Binding = default })], cancellationToken);

        public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
            string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken) =>
            _inner.UnwrapBatchAsync(keyId, [.. items.Select(static x => x with { Binding = default })], cancellationToken);
    }

    private sealed class MatchingProvider(InMemoryKeyWrappingProvider inner) : IKeyWrappingProvider, IBatchKeyWrappingProvider
    {
        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => inner.Capabilities;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.RewrapAsync(wrappedKey, context, cancellationToken);

        public Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
            string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken) =>
            inner.WrapBatchAsync(keyId, [.. items.ToDictionary(static x => x.DataKey).Values], cancellationToken);

        public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
            string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken) =>
            inner.UnwrapBatchAsync(keyId, items, cancellationToken);
    }

    /// <summary>Remembers the first wrapped key of each data key and returns it again, also after a rotation.</summary>
    private sealed class RepeatingProvider(InMemoryKeyWrappingProvider inner, bool isBatchOnly)
        : IKeyWrappingProvider, IBatchKeyWrappingProvider
    {
        private readonly Dictionary<string, byte[]> _wrapped = [];

        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => inner.Capabilities;

        public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken)
        {
            var value = GetValue(dataKey);
            if (!_wrapped.TryGetValue(value, out var wrapped))
            {
                wrapped = _wrapped[value] = await inner.WrapAsync(dataKey, context, cancellationToken);
            }

            return isBatchOnly ? await inner.WrapAsync(dataKey, context, cancellationToken) : wrapped;
        }

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.RewrapAsync(wrappedKey, context, cancellationToken);

        public async Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
            string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken) =>
            isBatchOnly
                ? [.. items.Select(x => new WrapBatchResult(_wrapped[GetValue(x.DataKey)]))]
                : await inner.WrapBatchAsync(keyId, items, cancellationToken);

        public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
            string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken) =>
            inner.UnwrapBatchAsync(keyId, items, cancellationToken);

        private static string GetValue(SecretKey key)
        {
            var copy = new byte[SecretKey.Size];
            key.Read(copy, static (bytes, target) => bytes.CopyTo(target));
            return Convert.ToHexString(copy);
        }
    }

    /// <summary>Returns the results of a batch in reverse order.</summary>
    private sealed class ReorderingProvider(InMemoryKeyWrappingProvider inner) : ForgetfulWrapper(inner), IBatchKeyWrappingProvider
    {
        private readonly InMemoryKeyWrappingProvider _inner = inner;

        public async Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
            string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken) =>
            [.. (await _inner.WrapBatchAsync(keyId, items, cancellationToken)).Reverse()];

        public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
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

    /// <summary>Provider whose indexes have one mistake.</summary>
    private sealed class BrokenIndexProvider(InMemoryKeyWrappingProvider inner, string violation) : IKeyWrappingProvider, IIndexKeyProvider
    {
        private byte _version;

        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities =>
            violation == "undeclared" ? ProviderCapabilities.None : ProviderCapabilities.SearchIndex;

        public void Rotate() => _version++;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.RewrapAsync(wrappedKey, context, cancellationToken);

        public async Task<IReadOnlyList<IndexKeyResult>> ComputeIndexBatchAsync(
            string keyId, IReadOnlyList<ReadOnlyMemory<byte>> digests, CancellationToken cancellationToken)
        {
            var isUnknown = keyId is not ("index" or "other");
            var results = await inner.ComputeIndexBatchAsync(
                (violation == "unknown" && isUnknown) || (violation == "shared" && !isUnknown) ? "index" : keyId,
                digests,
                cancellationToken);
            return [.. results.Select((x, i) => new IndexKeyResult(Change(x.Index.ToArray(), digests[i].ToArray(), i)))];
        }

        public IReadOnlyList<string> GetKeyAddresses(string keyId) =>
            inner.GetKeyAddresses(violation == "address" ? "index" : keyId);

        private byte[] Change(byte[] index, byte[] digest, int position)
        {
            switch (violation)
            {
                case "random":
                    return SecretKey.Generate().DangerousGetBuffer().ToArray();
                case "truncated":
                    // Uses only the beginning of the digest.
                    return [.. index.Select((_, i) => digest[i % 16])];
                case "plain":
                    return digest;
                case "positional":
                    index[0] ^= (byte)(position is 1 or 2 ? position : 0);
                    return index;
                case "short":
                    return index[..16];
                case "latest":
                    index[0] ^= _version;
                    return index;
                default:
                    return index;
            }
        }
    }
}
