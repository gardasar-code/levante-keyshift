using System.Diagnostics;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <inheritdoc cref="IEnvelopeMigrator"/>
internal sealed class EnvelopeMigrator(PolicySnapshotHolder policies, KeyshiftTelemetry telemetry) : IEnvelopeMigrator
{
    public async Task<MigrationResult> MigrateAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start("migrate");
        try
        {
            var layout = EnvelopeReader.Read(envelope.Span);
            var policy = policies.Current;
            var (source, isWriteRoute) = policy.ResolveRead(context, envelope.Span, layout);
            operation.SetRoute(source.Provider.ProviderId, isWriteRoute);

            var associatedData = AssociatedData.Create(context, layout.AlgorithmId);
            var target = isWriteRoute ? source : policy.ResolveWrite(context);
            var wrapped = isWriteRoute
                ? await RefreshAsync(source, envelope[layout.WrappedKey], associatedData, cancellationToken)
                    .ConfigureAwait(false)
                : await TransferAsync(source, target, envelope, layout, associatedData, cancellationToken)
                    .ConfigureAwait(false);

            // Without context binding the KMS rewraps on its side: the data key stays there, and the migration role may
            // have no permission to unwrap it.
            if (wrapped is { } candidate
                && (!isWriteRoute || target.Provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding)))
            {
                await VerifyAsync(target, candidate, envelope, layout, associatedData, cancellationToken).ConfigureAwait(false);
            }

            var result = wrapped is { } value
                ? new MigrationResult(
                    MigrationAction.Rewrapped,
                    ReplaceWrappedKey(envelope.Span, layout, target, value.Span))
                : new MigrationResult(MigrationAction.Unchanged, envelope);
            telemetry.RecordMigration(result.Action);
            return result;
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
    }

    /// <summary>The route is already the target: if supported, rewraps with the latest version of the same key.</summary>
    private static async Task<ReadOnlyMemory<byte>?> RefreshAsync(
        ResolvedRoute route, ReadOnlyMemory<byte> wrappedKey, AssociatedData associatedData, CancellationToken cancellationToken)
    {
        if (!route.Provider.Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            return null;
        }

        var result = await ProviderCalls.RewrapAsync(route, wrappedKey, associatedData, cancellationToken).ConfigureAwait(false);
        if (result.IsChanged)
        {
            return result.WrappedKey;
        }

        // Not a ternary operator: there null would become an empty ReadOnlyMemory, i.e. an envelope without a data key.
        return null;
    }

    /// <summary>
    /// Different key or KMS: unwraps the DEK at the source and wraps it at the target. Before that, verifies all
    /// the data so as not to migrate a corrupted record.
    /// </summary>
    private static async Task<ReadOnlyMemory<byte>?> TransferAsync(
        ResolvedRoute source,
        ResolvedRoute target,
        ReadOnlyMemory<byte> envelope,
        EnvelopeLayout layout,
        AssociatedData associatedData,
        CancellationToken cancellationToken)
    {
        using var key = await ProviderCalls.UnwrapAsync(
            source, envelope[layout.WrappedKey], associatedData, cancellationToken).ConfigureAwait(false);
        using (var plaintext = new SensitiveBuffer(envelope[layout.Ciphertext].Length))
        {
            EnvelopeCipher.Open(key, associatedData, envelope.Span, layout, plaintext.WritableSpan);
        }

        return await ProviderCalls.WrapAsync(target, key, associatedData, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The result replaces a readable record, so the new wrapped key must unwrap to the data key of this very record.
    /// </summary>
    private static async Task VerifyAsync(
        ResolvedRoute route,
        ReadOnlyMemory<byte> wrappedKey,
        ReadOnlyMemory<byte> envelope,
        EnvelopeLayout layout,
        AssociatedData associatedData,
        CancellationToken cancellationToken)
    {
        using var key = await ProviderCalls.UnwrapAsync(route, wrappedKey, associatedData, cancellationToken).ConfigureAwait(false);
        if (!EnvelopeCipher.IsCommitted(key, associatedData, envelope.Span, layout))
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderRejected, "the new wrapped key does not match the envelope.");
        }
    }

    private static byte[] ReplaceWrappedKey(
        ReadOnlySpan<byte> source, EnvelopeLayout layout, ResolvedRoute target, ReadOnlySpan<byte> wrappedKey)
    {
        if (wrappedKey.IsEmpty)
        {
            // Such an envelope would lose its data key forever, so it must never reach storage.
            throw new UnreachableException("The wrapped data key is empty.");
        }

        var ciphertext = source[layout.Ciphertext];
        var result = GC.AllocateUninitializedArray<byte>(EnvelopeWriter.GetSize(
            target.Provider.ProviderId.Length, target.KeyId.Length, wrappedKey.Length, ciphertext.Length));
        var next = EnvelopeEncryptor.WriteFrame(result, target, wrappedKey, ciphertext.Length);
        source[layout.Nonce].CopyTo(result.AsSpan(next.Nonce));
        ciphertext.CopyTo(result.AsSpan(next.Ciphertext));
        source[layout.Tag].CopyTo(result.AsSpan(next.Tag));
        source[layout.Commitment].CopyTo(result.AsSpan(next.Commitment));
        return result;
    }
}
