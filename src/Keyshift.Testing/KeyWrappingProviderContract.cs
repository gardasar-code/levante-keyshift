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

    /// <summary>Runs all checks in sequence.</summary>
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

    /// <summary>When the capability is declared, rewrap keeps the data key and changes nothing without rotation.</summary>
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

    /// <summary>Cancellation by the caller propagates as <see cref="OperationCanceledException"/>.</summary>
    /// <param name="cancellationToken">Cancellation.</param>
    public async Task VerifyCancellationAsync(CancellationToken cancellationToken = default)
    {
        using var key = SecretKey.Generate();
        using var source = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        await source.CancelAsync().ConfigureAwait(false);
        try
        {
            await provider.WrapAsync(key, CreateContext(1), source.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        throw new ContractViolationException("a canceled operation completed successfully");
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
