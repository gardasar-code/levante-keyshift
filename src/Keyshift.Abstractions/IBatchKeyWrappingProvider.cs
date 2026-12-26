namespace Levante.Keyshift;

/// <summary>
/// Optional addition to <see cref="IKeyWrappingProvider"/>: wraps and unwraps many data keys with one logical key in one KMS
/// request. Used only if the provider also declares <see cref="ProviderCapabilities.Batch"/>.
/// </summary>
/// <remarks>
/// <para>Implement it on the same object as <see cref="IKeyWrappingProvider"/>. A wrapper around a provider must forward it
/// explicitly, otherwise the core makes a separate call for each key.</para>
/// <para>The result has exactly one entry for each item, in the same order. A rejected item is reported in its entry and does not
/// affect the others. If the request as a whole failed, or the KMS response cannot be matched to the items, the method throws, and
/// the core treats every item as failed.</para>
/// </remarks>
public interface IBatchKeyWrappingProvider
{
    /// <summary>Wraps data keys.</summary>
    /// <param name="keyId">Logical key name, the same for all items.</param>
    /// <param name="items">Data keys with their bindings. The core passes at most 128.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A wrapped key or an error for each item.</returns>
    /// <exception cref="KeyshiftException">The KMS refused the whole request or is unavailable.</exception>
    Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
        string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken = default);

    /// <summary>Unwraps wrapped keys and writes each key to its <see cref="UnwrapBatchItem.Destination"/>.</summary>
    /// <param name="keyId">Logical key name, the same for all items.</param>
    /// <param name="items">Wrapped keys with their bindings. The core passes at most 128.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>A result for each item. The key of a rejected item is not written.</returns>
    /// <exception cref="KeyshiftException">The KMS refused the whole request or is unavailable.</exception>
    Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
        string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken = default);
}

/// <summary>Data key to wrap.</summary>
/// <param name="DataKey">Data key. Owned by the caller.</param>
/// <param name="Binding">Context binding of this key, see <see cref="WrapContext.Binding"/>.</param>
public readonly record struct WrapBatchItem(SecretKey DataKey, ReadOnlyMemory<byte> Binding);

/// <summary>Wrapped key to unwrap.</summary>
/// <param name="WrappedKey">Wrapped key from the container.</param>
/// <param name="Destination">Empty key that the provider fills via <see cref="SecretKey.Import"/>.</param>
/// <param name="Binding">Context binding of this key, see <see cref="WrapContext.Binding"/>.</param>
public readonly record struct UnwrapBatchItem(ReadOnlyMemory<byte> WrappedKey, SecretKey Destination, ReadOnlyMemory<byte> Binding);

/// <summary>Result of wrapping one data key.</summary>
/// <param name="WrappedKey">Opaque wrapped key, 1–16384 bytes. Empty if there is an error.</param>
/// <param name="Error">Why this item was rejected.</param>
public readonly record struct WrapBatchResult(ReadOnlyMemory<byte> WrappedKey, KeyshiftException? Error = null);

/// <summary>Result of unwrapping one data key. The key itself is in <see cref="UnwrapBatchItem.Destination"/>.</summary>
/// <param name="Error">Why this item was rejected, or <see langword="null"/> if the key was unwrapped.</param>
public readonly record struct UnwrapBatchResult(KeyshiftException? Error = null);
