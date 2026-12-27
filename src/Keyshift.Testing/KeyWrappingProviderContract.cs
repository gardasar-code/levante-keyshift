using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;

namespace Levante.Keyshift.Testing;

/// <summary>
/// KMS adapter contract tests. Independent of the test framework: each check throws
/// <see cref="ContractViolationException"/> on violation.
/// </summary>
/// <param name="provider">The adapter under test.</param>
/// <param name="keyId">An existing logical key.</param>
/// <param name="unknownKeyId">A logical key that the adapter does not have.</param>
public sealed class KeyWrappingProviderContract(IKeyWrappingProvider provider, string keyId, string unknownKeyId)
{
    private const int MaxWrappedKeySize = 16384;

    /// <summary>Runs in sequence all checks that do not need a rotation of the key.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ContractViolationException">The adapter violates the contract.</exception>
    public async Task VerifyAllAsync(CancellationToken cancellationToken = default)
    {
        VerifyRouteCheck();
        await VerifyRoundTripAsync(cancellationToken).ConfigureAwait(false);
        await VerifyTamperedKeyIsRejectedAsync(cancellationToken).ConfigureAwait(false);
        await VerifyUnknownKeyIsRejectedAsync(cancellationToken).ConfigureAwait(false);
        await VerifyContextBindingAsync(cancellationToken).ConfigureAwait(false);
        await VerifyRewrapAsync(cancellationToken).ConfigureAwait(false);
        await VerifyBatchAsync(cancellationToken).ConfigureAwait(false);
        await VerifyCancellationAsync(cancellationToken).ConfigureAwait(false);
        await VerifyConcurrencyAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// When <see cref="IKeyRouteValidator"/> is implemented, it accepts the existing key. Otherwise a working policy would
    /// be rejected.
    /// </summary>
    public void VerifyRouteCheck() =>
        Require(provider is not IKeyRouteValidator validator || validator.CanServe(keyId), "route check rejects an existing key");

    /// <summary>A wrapped key unwraps to the same key, has a valid length and lacks the plaintext key.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyRoundTripAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var before = Copy(key);
        var wrapped = await provider.WrapAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);

        Require(wrapped is { Length: > 0 and <= MaxWrappedKeySize }, "wrapped key length must be 1 to 16384 bytes");
        Require(wrapped.AsSpan().IndexOf(before) < 0, "wrapped key contains the plaintext key");
        Require(key.HasValue && before.AsSpan().SequenceEqual(Copy(key)), "adapter changed or disposed a foreign key");

        using var unwrapped = await UnwrapAsync(wrapped, CreateContext(1), cancellationToken).ConfigureAwait(false);
        Require(before.AsSpan().SequenceEqual(Copy(unwrapped)), "a different key was unwrapped");
    }

    /// <summary>A modified wrapped key is rejected without writing the key.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyTamperedKeyIsRejectedAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var wrapped = await provider.WrapAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);
        wrapped[^5] ^= 1;
        await RequireRejectedAsync(
            () => UnwrapAsync(wrapped, CreateContext(1), cancellationToken), "tampered wrapped key").ConfigureAwait(false);
        await RequireRejectedAsync(
            () => UnwrapAsync(new byte[] { 0 }, CreateContext(1), cancellationToken), "garbage as a wrapped key")
            .ConfigureAwait(false);
    }

    /// <summary>An unknown key is rejected on write and on read.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyUnknownKeyIsRejectedAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var context = CreateContext(1);
        var unknown = context with { KeyId = unknownKeyId };
        var wrapped = await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
        await RequireRejectedAsync(() => provider.WrapAsync(key, unknown, cancellationToken), "wrap with unknown key")
            .ConfigureAwait(false);
        await RequireRejectedAsync(() => UnwrapAsync(wrapped, unknown, cancellationToken), "unwrap with unknown key")
            .ConfigureAwait(false);
    }

    /// <summary>When the capability is declared, a wrapped key does not unwrap with a different binding.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyContextBindingAsync(CancellationToken cancellationToken = default)
    {
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding))
        {
            return;
        }

        using var key = SecretKey.Generate();
        var wrapped = await provider.WrapAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);
        await RequireRejectedAsync(() => UnwrapAsync(wrapped, CreateContext(2), cancellationToken), "foreign binding")
            .ConfigureAwait(false);
    }

    /// <summary>When the capability is declared, rewrap changes nothing without rotation.</summary>
    /// <remarks>
    /// The new wrapped key appears only after a rotation, so it is checked by
    /// <see cref="VerifyRewrapAsync(Func{CancellationToken, Task}, CancellationToken)"/>.
    /// </remarks>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyRewrapAsync(CancellationToken cancellationToken = default)
    {
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            return;
        }

        using var key = SecretKey.Generate();
        var context = CreateContext(1);
        var wrapped = await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
        var result = await provider.RewrapAsync(wrapped, context, cancellationToken).ConfigureAwait(false);
        Require(!result.IsChanged, "latest-version wrapped key must not change, else migration is not idempotent");
        using var unwrapped = await UnwrapAsync(wrapped, context, cancellationToken).ConfigureAwait(false);
        Require(Copy(key).AsSpan().SequenceEqual(Copy(unwrapped)), "rewrapping changed the data key");
    }

    /// <summary>
    /// When the capability is declared, rewrap after a rotation gives a new wrapped key with the same data key and binding, and the
    /// second rewrap changes nothing. New wraps after a rotation use the latest key version, single and in a batch.
    /// </summary>
    /// <remarks>
    /// <see cref="VerifyAllAsync"/> cannot rotate the key by itself and does not include this check. Without it, an adapter that
    /// loses the data key during a rotation passes the contract, and migrated records become unreadable. So does an adapter that
    /// writes new records with the old version, and that version can then never be retired. If <see cref="ProviderCapabilities.Rewrap"/>
    /// is not declared or a test cannot rotate the key, for example for lack of permissions, check the rotation of this adapter by hand.
    /// </remarks>
    /// <param name="rotate">
    /// Creates a new version of the existing key in the KMS. Old versions must stay available for reading. The function must return only
    /// when the adapter can see the new version, for example after its cache has expired.
    /// </param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ContractViolationException">The adapter violates the contract.</exception>
    public async Task VerifyRewrapAsync(Func<CancellationToken, Task> rotate, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rotate);
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            return;
        }

        using var key = SecretKey.Generate();
        var context = CreateContext(1);
        var wrapped = await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
        await rotate(cancellationToken).ConfigureAwait(false);

        var result = await provider.RewrapAsync(wrapped, context, cancellationToken).ConfigureAwait(false);
        Require(result.IsChanged, "old-version wrapped key must change after a rotation, else migration skips the record");
        Require(result.WrappedKey.Length is > 0 and <= MaxWrappedKeySize, "rewrapped key length must be 1 to 16384 bytes");
        Require(result.WrappedKey.Span.IndexOf(Copy(key)) < 0, "rewrapped key contains the plaintext key");
        foreach (var version in new[] { result.WrappedKey, wrapped })
        {
            try
            {
                using var unwrapped = await UnwrapAsync(version, context, cancellationToken).ConfigureAwait(false);
                Require(Copy(key).AsSpan().SequenceEqual(Copy(unwrapped)), "rewrapping changed the data key");
            }
            catch (KeyshiftException exception)
            {
                throw new ContractViolationException("a wrapped key cannot be unwrapped after a rotation", exception);
            }
        }

        if (provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding))
        {
            await RequireRejectedAsync(
                () => UnwrapAsync(result.WrappedKey, CreateContext(2), cancellationToken), "foreign binding of a rewrapped key")
                .ConfigureAwait(false);
        }

        var repeated = await provider.RewrapAsync(result.WrappedKey, context, cancellationToken).ConfigureAwait(false);
        Require(!repeated.IsChanged, "latest-version wrapped key must not change, else migration is not idempotent");

        // The contract does not know the format of a wrapped key, so the version is checked with a rewrap.
        foreach (var fresh in await WrapTwiceAsync(key, context, cancellationToken).ConfigureAwait(false))
        {
            var latest = await provider.RewrapAsync(fresh, context, cancellationToken).ConfigureAwait(false);
            Require(!latest.IsChanged, "a new wrap after a rotation must use the latest key version");
        }
    }

    /// <summary>
    /// Two wraps of the same data key with the same binding differ, single and in a batch. For adapters whose encryption needs a new
    /// nonce each time, such as AES-GCM: a repeated nonce breaks it, and the records stay readable, so nothing else shows it.
    /// </summary>
    /// <remarks>
    /// <see cref="VerifyAllAsync"/> does not include this check: a wrap that is always the same, such as AES Key Wrap, is valid too.
    /// The check does not prove that nonces never repeat.
    /// </remarks>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ContractViolationException">Two wrapped keys are the same.</exception>
    public async Task VerifyWrapIsRandomizedAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var wrapped = await WrapTwiceAsync(key, CreateContext(1), cancellationToken).ConfigureAwait(false);
        Require(
            wrapped.Select(static x => Convert.ToHexString(x.Span)).Distinct().Count() == wrapped.Count,
            "two wraps of the same key must differ");
    }

    /// <summary>
    /// When the capability is declared, a batch keeps the order and the binding of each key, and a rejected item does not affect
    /// the others.
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyBatchAsync(CancellationToken cancellationToken = default)
    {
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.Batch))
        {
            return;
        }

        Require(provider is IBatchKeyWrappingProvider, "batches are declared but IBatchKeyWrappingProvider is not implemented");
        var batch = (IBatchKeyWrappingProvider)provider;
        const int count = 5;
        const int tampered = 2;
        const int foreign = 3;
        var hasBinding = provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding);
        SecretKey[] keys = [.. Enumerable.Range(0, count).Select(static _ => SecretKey.Generate())];
        SecretKey[] unwrapped = [.. Enumerable.Range(0, count).Select(static _ => SecretKey.CreateEmpty())];
        try
        {
            WrapBatchItem[] wrapItems = [.. keys.Select((x, i) => new WrapBatchItem(x, CreateContext((byte)i).Binding))];
            var wrapped = await batch.WrapBatchAsync(keyId, wrapItems, cancellationToken).ConfigureAwait(false);
            Require(
                wrapped.Count == count && wrapped.All(static x => x is { Error: null, WrappedKey.Length: > 0 and <= MaxWrappedKeySize }),
                "every key of a batch must be wrapped");

            // Single operations must read what a batch has written, and the other way round.
            try
            {
                using var single = await UnwrapAsync(
                    wrapped[0].WrappedKey, CreateContext(0), cancellationToken).ConfigureAwait(false);
                Require(Copy(keys[0]).AsSpan().SequenceEqual(Copy(single)), "a single call unwrapped a different key than a batch wrapped");
            }
            catch (KeyshiftException exception)
            {
                throw new ContractViolationException("a single call cannot unwrap a key wrapped in a batch", exception);
            }

            UnwrapBatchItem[] items = [.. wrapped.Select((x, i) =>
                new UnwrapBatchItem(x.WrappedKey, unwrapped[i], CreateContext((byte)i).Binding))];
            items[1] = items[1] with
            {
                WrappedKey = await provider.WrapAsync(keys[1], CreateContext(1), cancellationToken).ConfigureAwait(false),
            };
            var changed = items[tampered].WrappedKey.ToArray();
            changed[^5] ^= 1;
            items[tampered] = items[tampered] with { WrappedKey = changed };
            items[foreign] = items[foreign] with { Binding = items[0].Binding };

            var results = await UnwrapBatchAsync(batch, items, keyId, cancellationToken).ConfigureAwait(false);
            Require(results.Count == count, "a batch must have one result for each item");
            for (var i = 0; i < count; i++)
            {
                var isRejected = i == tampered || (i == foreign && hasBinding);
                Require((results[i].Error is not null) == isRejected, "only a tampered item and a foreign binding must be rejected in a batch");
                Require(unwrapped[i].HasValue != isRejected, "a key must be written exactly when its item is not rejected");
                Require(isRejected || Copy(keys[i]).AsSpan().SequenceEqual(Copy(unwrapped[i])), "a batch mixed up the keys");
            }

            await RequireRejectedAsync(
                () => batch.WrapBatchAsync(unknownKeyId, wrapItems, cancellationToken), "batch wrap with unknown key")
                .ConfigureAwait(false);
            using var destination = SecretKey.CreateEmpty();
            UnwrapBatchItem[] valid = [items[0] with { Destination = destination }];
            await RequireRejectedAsync(
                () => batch.UnwrapBatchAsync(unknownKeyId, valid, cancellationToken), "batch unwrap with unknown key")
                .ConfigureAwait(false);
            await RequireCanceledAsync(x => batch.WrapBatchAsync(keyId, wrapItems, x), cancellationToken).ConfigureAwait(false);
            await RequireCanceledAsync(x => batch.UnwrapBatchAsync(keyId, valid, x), cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            foreach (var key in keys.Concat(unwrapped))
            {
                key.Dispose();
            }
        }
    }

    /// <summary>
    /// When the capability is declared, an index depends only on the key and the whole digest: it is the same in any call and any batch and
    /// survives a rotation of the key.
    /// </summary>
    /// <remarks>
    /// <see cref="VerifyAllAsync"/> does not know an index key and does not include this check. Without it, an adapter whose indexes change
    /// passes the contract, and stored records silently stop being found. The check cannot see that the KMS keeps the key inside and that
    /// the index is exactly HMAC-SHA-256.
    /// </remarks>
    /// <param name="indexKeyId">An existing logical key for indexes, not used for data keys.</param>
    /// <param name="otherIndexKeyId">Another existing key for indexes.</param>
    /// <param name="rotate">
    /// Creates a new version of <paramref name="indexKeyId"/> in the KMS, or does nothing if the KMS has no versions. The function must return
    /// only when the adapter can see the new version.
    /// </param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="ContractViolationException">The adapter violates the contract.</exception>
    [Experimental(SearchIndexDiagnostics.ExperimentalId)]
    public async Task VerifySearchIndexAsync(
        string indexKeyId, string otherIndexKeyId, Func<CancellationToken, Task> rotate, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(rotate);
        if (!provider.Capabilities.HasFlag(ProviderCapabilities.SearchIndex))
        {
            return;
        }

        Require(provider is IIndexKeyProvider, "search indexes are declared but IIndexKeyProvider is not implemented");
        var indexer = (IIndexKeyProvider)provider;

        // The second digest differs from the first one only in the last bit, the fourth one repeats the first one.
        var digest = SHA256.HashData([1]);
        var similar = digest.ToArray();
        similar[^1] ^= 1;
        ReadOnlyMemory<byte>[] digests = [digest, similar, SHA256.HashData([2]), digest];
        var indexes = await ComputeIndexesAsync(indexer, indexKeyId, digests, cancellationToken).ConfigureAwait(false);
        Require(indexes[0] == indexes[3], "equal digests must have equal indexes");
        Require(indexes.Distinct().Count() == 3, "different digests must have different indexes");
        Require(!indexes.Contains(Convert.ToHexString(digest)), "an index must not be the digest itself");

        Require(
            !indexer.GetKeyAddresses(indexKeyId).Intersect(indexer.GetKeyAddresses(otherIndexKeyId), StringComparer.Ordinal).Any(),
            "different keys must have different addresses, else a valid policy is rejected");

        var foreign = await ComputeIndexesAsync(indexer, otherIndexKeyId, digests, cancellationToken).ConfigureAwait(false);
        Require(!foreign.Intersect(indexes).Any(), "different keys must give different indexes");

        for (var i = 0; i < digests.Length; i++)
        {
            var single = await ComputeIndexesAsync(indexer, indexKeyId, [digests[i]], cancellationToken).ConfigureAwait(false);
            Require(single[0] == indexes[i], "an index must not depend on the batch");
        }

        await RequireRejectedAsync(
            () => indexer.ComputeIndexBatchAsync(unknownKeyId, digests, cancellationToken), "index with unknown key").ConfigureAwait(false);
        await RequireCanceledAsync(x => indexer.ComputeIndexBatchAsync(indexKeyId, digests, x), cancellationToken).ConfigureAwait(false);

        await rotate(cancellationToken).ConfigureAwait(false);
        var rotated = await ComputeIndexesAsync(indexer, indexKeyId, digests, cancellationToken).ConfigureAwait(false);
        Require(rotated.SequenceEqual(indexes), "a rotation of the key must not change indexes, else stored records are not found");
    }

    /// <summary>
    /// Cancellation by the caller propagates as <see cref="OperationCanceledException"/> from wrap, unwrap and, when the capability
    /// is declared, rewrap.
    /// </summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyCancellationAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        var context = CreateContext(1);
        var wrapped = await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
        await RequireCanceledAsync(x => provider.WrapAsync(key, context, x), cancellationToken).ConfigureAwait(false);
        await RequireCanceledAsync(
            async x =>
            {
                using var unwrapped = await UnwrapAsync(wrapped, context, x).ConfigureAwait(false);
            },
            cancellationToken).ConfigureAwait(false);
        if (provider.Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            await RequireCanceledAsync(x => provider.RewrapAsync(wrapped, context, x), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Concurrent calls do not mix up keys.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyConcurrencyAsync(CancellationToken cancellationToken = default) =>
        await Task.WhenAll(Enumerable.Range(0, 16).Select(_ => VerifyRoundTripAsync(cancellationToken))).ConfigureAwait(false);

    private static byte[] Copy(SecretKey key)
    {
        var copy = new byte[SecretKey.Size];
        key.Read(copy, static (bytes, target) => bytes.CopyTo(target));
        return copy;
    }

    private static void Require(bool condition, string message)
    {
        if (!condition)
        {
            throw new ContractViolationException(message);
        }
    }

    private static async Task RequireRejectedAsync(Func<Task> action, string scenario)
    {
        try
        {
            await action().ConfigureAwait(false);
        }
        catch (KeyshiftException)
        {
            return;
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            throw new ContractViolationException(
                $"{scenario}: expected KeyshiftException, got {exception.GetType().Name}", exception);
        }

        throw new ContractViolationException($"{scenario}: the operation completed successfully");
    }

    private static async Task RequireCanceledAsync(Func<CancellationToken, Task> action, CancellationToken cancellationToken)
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        await source.CancelAsync().ConfigureAwait(false);
        try
        {
            await action(source.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        throw new ContractViolationException("a canceled operation completed successfully");
    }

    [Experimental(SearchIndexDiagnostics.ExperimentalId)]
    private static async Task<string[]> ComputeIndexesAsync(
        IIndexKeyProvider indexer, string indexKeyId, ReadOnlyMemory<byte>[] digests, CancellationToken cancellationToken)
    {
        var results = await indexer.ComputeIndexBatchAsync(indexKeyId, digests, cancellationToken).ConfigureAwait(false);
        Require(
            results.Count == digests.Length && results.All(static x => x is { Error: null, Index.Length: SHA256.HashSizeInBytes }),
            "every digest must have an index of 32 bytes");
        return [.. results.Select(static x => Convert.ToHexString(x.Index.Span))];
    }

    private static async Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
        IBatchKeyWrappingProvider batch, UnwrapBatchItem[] items, string keyId, CancellationToken cancellationToken)
    {
        try
        {
            return await batch.UnwrapBatchAsync(keyId, items, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            throw new ContractViolationException("a rejected item must not fail the whole batch", exception);
        }
    }

    /// <summary>
    /// Wraps the key with two single calls and, when the capability is declared, twice in one batch. There the second item is a copy:
    /// the core never repeats a key object in a batch, so an adapter may rely on it.
    /// </summary>
    private async Task<IReadOnlyList<ReadOnlyMemory<byte>>> WrapTwiceAsync(
        SecretKey key, WrapContext context, CancellationToken cancellationToken)
    {
        List<ReadOnlyMemory<byte>> wrapped =
        [
            await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false),
            await provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false),
        ];
        if (provider.Capabilities.HasFlag(ProviderCapabilities.Batch) && provider is IBatchKeyWrappingProvider batch)
        {
            using var copy = SecretKey.CreateEmpty();
            copy.Import(Copy(key));
            var results = await batch.WrapBatchAsync(
                keyId,
                [new WrapBatchItem(key, context.Binding), new WrapBatchItem(copy, context.Binding)],
                cancellationToken).ConfigureAwait(false);
            Require(results.Count == 2 && results.All(static x => x.Error is null), "every key of a batch must be wrapped");
            wrapped.AddRange(results.Select(static x => x.WrappedKey));
        }

        return wrapped;
    }

    private WrapContext CreateContext(byte seed) => new(
        keyId,
        provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding) ? SHA256.HashData([seed]) : default);

    private async Task<SecretKey> UnwrapAsync(
        ReadOnlyMemory<byte> wrapped, WrapContext context, CancellationToken cancellationToken)
    {
        var destination = SecretKey.CreateEmpty();
        try
        {
            await provider.UnwrapAsync(wrapped, destination, context, cancellationToken).ConfigureAwait(false);
            Require(destination.HasValue, "adapter did not write the key");
            return destination;
        }
        catch
        {
            var isFilled = destination.HasValue;
            destination.Dispose();
            Require(!isFilled, "adapter wrote the key and reported a failure");
            throw;
        }
    }
}

/// <summary>The adapter violates the <see cref="IKeyWrappingProvider"/> contract.</summary>
/// <param name="message">Violation description.</param>
/// <param name="innerException">The original exception.</param>
public sealed class ContractViolationException(string message, Exception? innerException = null)
    : Exception(message, innerException);
