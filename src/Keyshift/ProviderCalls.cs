using Levante.Keyshift.Crypto;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <summary>Provider calls with validation of their responses. The provider may be third-party, so it is not trusted.</summary>
internal static class ProviderCalls
{
    public static Task<byte[]> WrapAsync(
        ResolvedRoute route, SecretKey key, AssociatedData associatedData, CancellationToken cancellationToken) =>
        GuardAsync(
            async () =>
            {
                var context = CreateContext(route, associatedData);
                var wrapped = await route.Provider.WrapAsync(key, context, cancellationToken).ConfigureAwait(false);
                return IsValidWrappedKey(wrapped?.Length ?? 0) ? wrapped! : throw InvalidWrappedKey();
            },
            cancellationToken);

    public static Task<SecretKey> UnwrapAsync(
        ResolvedRoute route,
        ReadOnlyMemory<byte> wrappedKey,
        AssociatedData associatedData,
        CancellationToken cancellationToken) =>
        GuardAsync(
            async () =>
            {
                var key = SecretKey.CreateEmpty();
                try
                {
                    var context = CreateContext(route, associatedData);
                    await route.Provider.UnwrapAsync(wrappedKey, key, context, cancellationToken).ConfigureAwait(false);
                    return key.HasValue ? key : throw MissingKey();
                }
                catch
                {
                    key.Dispose();
                    throw;
                }
            },
            cancellationToken);

    public static Task<RewrapResult> RewrapAsync(
        ResolvedRoute route,
        ReadOnlyMemory<byte> wrappedKey,
        AssociatedData associatedData,
        CancellationToken cancellationToken) =>
        GuardAsync(
            async () =>
            {
                var context = CreateContext(route, associatedData);
                var result = await route.Provider.RewrapAsync(wrappedKey, context, cancellationToken).ConfigureAwait(false);
                return !result.IsChanged || IsValidWrappedKey(result.WrappedKey.Length)
                    ? result
                    : throw InvalidWrappedKey();
            },
            cancellationToken);

    public static WrapContext CreateContext(ResolvedRoute route, AssociatedData associatedData) => new(
        route.KeyId,
        route.Provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding) ? associatedData.ComputeBinding() : default);

    public static bool IsValidWrappedKey(int length) => length is > 0 and <= EnvelopeFormat.MaxWrappedKeySize;

    public static KeyProviderException InvalidWrappedKey() =>
        new(KeyshiftErrorCode.ProviderRejected, "the provider returned a wrapped key of invalid length.");

    public static KeyProviderException MissingKey() =>
        new(KeyshiftErrorCode.ProviderRejected, "the provider did not return a data key.");

    /// <summary>Checks that a batch has one result for each item.</summary>
    public static void CheckCount<T>(IReadOnlyList<T> results, int count)
    {
        if (results.Count != count)
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderRejected, "the provider returned a different number of results.");
        }
    }

    /// <summary>Maps any failure of the adapter to the common hierarchy.</summary>
    public static async Task<T> GuardAsync<T>(Func<Task<T>> call, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return await call().ConfigureAwait(false);
        }
        catch (KeyshiftException)
        {
            throw;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException exception)
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderTimeout, "the provider aborted the operation.", isTransient: true, exception);
        }
#pragma warning disable CA1031 // Trust boundary: any adapter exception is mapped to the common hierarchy.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderRejected, "unexpected provider failure.", innerException: exception);
        }
    }
}
