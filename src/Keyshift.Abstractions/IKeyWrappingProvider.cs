using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift;

/// <summary>KMS port: protects a data key with a key that never leaves the KMS.</summary>
/// <remarks>
/// <para>Implementations must be thread-safe and report failures via <see cref="KeyProviderException"/>
/// or <see cref="KeyshiftOverloadedException"/>. Cancellation by the caller propagates as
/// <see cref="OperationCanceledException"/>.</para>
/// <para>Conformance is verified by the contract tests from the <c>Levante.Keyshift.Testing</c> package.</para>
/// </remarks>
public interface IKeyWrappingProvider
{
    /// <summary>Stable logical name, ASCII <c>[a-z][a-z0-9-]{0,62}</c>. Written to the container.</summary>
    string ProviderId { get; }

    /// <summary>Capabilities. Do not change over the lifetime of the instance.</summary>
    ProviderCapabilities Capabilities { get; }

    /// <summary>Wraps a data key.</summary>
    /// <param name="dataKey">Data key. Owned by the caller.</param>
    /// <param name="context">Logical key and context binding.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>Opaque wrapped key, 1–16384 bytes.</returns>
    /// <exception cref="KeyshiftException">The KMS refused or is unavailable.</exception>
    Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default);

    /// <summary>Unwraps a wrapped key and writes the key to <paramref name="destination"/>.</summary>
    /// <param name="wrappedKey">Wrapped key from the container.</param>
    /// <param name="destination">Empty key that the provider fills via <see cref="SecretKey.Import"/>.</param>
    /// <param name="context">Logical key and context binding.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <exception cref="KeyshiftException">The KMS refused or is unavailable.</exception>
    Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default);

    /// <summary>
    /// Moves a wrapped key to the latest version of the same key. Called only if the provider declares the capability
    /// <see cref="ProviderCapabilities.Rewrap"/>.
    /// </summary>
    /// <param name="wrappedKey">Wrapped key from the container.</param>
    /// <param name="context">Logical key and context binding.</param>
    /// <param name="cancellationToken">Cancellation.</param>
    /// <returns>The new wrapped key, or an indication that the version is already the latest.</returns>
    /// <exception cref="KeyshiftException">The KMS refused or is unavailable.</exception>
    /// <exception cref="NotSupportedException">The provider does not support the operation.</exception>
    Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default) =>
        throw new NotSupportedException("LKS5104: the provider does not support rewrapping.");
}

/// <summary>Provider capabilities.</summary>
[Flags]
public enum ProviderCapabilities
{
    /// <summary>Wrap and unwrap only.</summary>
    None = 0,

    /// <summary><see cref="IKeyWrappingProvider.RewrapAsync"/> is supported.</summary>
    Rewrap = 1,

    /// <summary>The provider honors <see cref="WrapContext.Binding"/>.</summary>
    ContextBinding = 2,

    /// <summary><see cref="IBatchKeyWrappingProvider"/> is supported.</summary>
    Batch = 4,

    /// <summary><see cref="IIndexKeyProvider"/> is supported.</summary>
    [Experimental(SearchIndexDiagnostics.ExperimentalId)]
    SearchIndex = 8,
}

/// <summary>Wrapping parameters.</summary>
/// <param name="KeyId">Logical key name, already validated by the policy.</param>
/// <param name="Binding">
/// Context binding: SHA-256 of the canonical AAD. Empty if the provider does not declare
/// <see cref="ProviderCapabilities.ContextBinding"/>.
/// </param>
public readonly record struct WrapContext(string KeyId, ReadOnlyMemory<byte> Binding = default)
{
    /// <summary>Returns a constant string: key names must not reach logs.</summary>
    public override string ToString() => nameof(WrapContext);
}

/// <summary>Rewrap result.</summary>
/// <param name="IsChanged"><see langword="false"/> if the wrapped key already uses the latest key version.</param>
/// <param name="WrappedKey">The new wrapped key. Empty if nothing changed.</param>
public readonly record struct RewrapResult(bool IsChanged, ReadOnlyMemory<byte> WrappedKey)
{
    /// <summary>The wrapped key already uses the latest key version.</summary>
    public static RewrapResult Unchanged => default;

    /// <summary>The wrapped key was updated.</summary>
    /// <param name="wrappedKey">The new wrapped key.</param>
    public static RewrapResult Changed(ReadOnlyMemory<byte> wrappedKey) => new(true, wrappedKey);
}
