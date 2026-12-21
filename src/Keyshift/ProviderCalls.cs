using Levante.Keyshift.Crypto;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <summary>Вызовы провайдера с проверкой его ответов. Провайдер может быть сторонним, поэтому ему не доверяют.</summary>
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
                    return key.HasValue
                        ? key
                        : throw new KeyProviderException(
                            KeyshiftErrorCode.ProviderRejected, "провайдер не вернул ключ данных.");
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

    private static WrapContext CreateContext(ResolvedRoute route, AssociatedData associatedData) => new(
        route.KeyId,
        route.Provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding) ? associatedData.ComputeBinding() : default);

    private static bool IsValidWrappedKey(int length) => length is > 0 and <= EnvelopeFormat.MaxWrappedKeySize;

    private static KeyProviderException InvalidWrappedKey() =>
        new(KeyshiftErrorCode.ProviderRejected, "провайдер вернул обёртку недопустимой длины.");

    private static async Task<T> GuardAsync<T>(Func<Task<T>> call, CancellationToken cancellationToken)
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
                KeyshiftErrorCode.ProviderTimeout, "провайдер прервал операцию.", isTransient: true, exception);
        }
#pragma warning disable CA1031 // Граница доверия: любое исключение адаптера приводится к общей иерархии.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderRejected, "непредвиденный сбой провайдера.", innerException: exception);
        }
    }
}
