using System.Diagnostics;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <inheritdoc cref="IEnvelopeMigrator"/>
internal sealed class EnvelopeMigrator(PolicySnapshotHolder policies, KeyshiftTelemetry telemetry) : IEnvelopeMigrator
{
    private const string MigrateBatch = "migrate_batch";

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
            MigrationResult result;
            if (target.AlgorithmId != layout.AlgorithmId)
            {
                result = await ReencryptAsync(source, target, envelope, layout, associatedData, context, cancellationToken)
                    .ConfigureAwait(false);
            }
            else
            {
                var wrapped = isWriteRoute
                    ? await RefreshAsync(source, envelope, layout, associatedData, cancellationToken).ConfigureAwait(false)
                    : await TransferAsync(source, target, envelope, layout, associatedData, cancellationToken)
                        .ConfigureAwait(false);
                result = CreateResult(envelope, layout, target, wrapped);
            }

            telemetry.RecordMigration(result.Action);
            return result;
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
    }

    public async Task<IReadOnlyList<MigrateBatchItem>> MigrateBatchAsync(
        IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start(MigrateBatch);
        BatchEntry[] entries = [];
        try
        {
            entries = EnvelopeBatch.CreateEntries(items);
            cancellationToken.ThrowIfCancellationRequested();
            var calls = new BatchCalls();
            var policy = policies.Current;
            foreach (var entry in entries)
            {
                entry.Prepare(policy);
            }

            var results = new Dictionary<BatchEntry, MigrationResult>();
            await calls.ForEachAsync(entries.Where(static x => x.Error is null && x.IsWriteRoute), static x => x.Source!, async entry =>
            {
                var wrapped = await RefreshAsync(
                    entry.Source!, entry.Envelope, entry.Layout, entry.AssociatedData, cancellationToken).ConfigureAwait(false);
                results.Add(entry, CreateResult(entry.Envelope, entry.Layout, entry.Target!, wrapped));
            }).ConfigureAwait(false);

            foreach (var group in entries
                .Where(static x => x.Error is null && !x.IsWriteRoute)
                .GroupBy(static x => (Source: x.Source!, Target: x.Target!)))
            {
                await TransferAsync(
                    calls, group.Key.Source, group.Key.Target, [.. group], cancellationToken).ConfigureAwait(false);
                foreach (var entry in group.Where(static x => x.Error is null))
                {
                    results.Add(entry, entry.IsReencrypted
                        ? new MigrationResult(MigrationAction.Reencrypted, entry.Envelope)
                        : CreateResult(entry.Envelope, entry.Layout, entry.Target!, entry.NewWrappedKey));
                    entry.Dispose();
                }
            }

            foreach (var result in results.Values)
            {
                telemetry.RecordMigration(result.Action);
            }

            telemetry.RecordBatch(operation, MigrateBatch, entries);
            return Array.ConvertAll(
                entries, x => x.Error is { } error ? new MigrateBatchItem(error) : new MigrateBatchItem(results[x]));
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
        finally
        {
            foreach (var entry in entries)
            {
                entry.Dispose();
            }
        }
    }

    /// <summary>The same steps as for a single record, each of them for the whole group.</summary>
    private static async Task TransferAsync(
        BatchCalls calls,
        ResolvedRoute source,
        ResolvedRoute target,
        BatchEntry[] entries,
        CancellationToken cancellationToken)
    {
        await calls.UnwrapAsync(source, entries, static x => x.WrappedKey, cancellationToken).ConfigureAwait(false);
        Check(static x =>
        {
            if (x.ChangesAlgorithm)
            {
                x.StartReencryption();
            }
            else
            {
                CheckData(x.Key, x.AssociatedData, x.Envelope.Span, x.Layout);
            }
        });
        await calls.WrapAsync(target, entries, cancellationToken).ConfigureAwait(false);
        foreach (var entry in entries.Where(static x => x.Error is null && x.ChangesAlgorithm))
        {
            entry.FinishReencryption();
        }

        await calls.UnwrapAsync(target, entries, static x => x.NewWrappedKey, cancellationToken).ConfigureAwait(false);
        Check(static x => CheckCommitment(x.Key, x.AssociatedData, x.Envelope.Span, x.Layout));

        void Check(Action<BatchEntry> check)
        {
            foreach (var entry in entries.Where(static x => x.Error is null))
            {
                try
                {
                    check(entry);
                }
                catch (KeyshiftException exception)
                {
                    entry.Fail(exception);
                }
            }
        }
    }

    /// <summary>The route is already the target: if supported, rewraps with the latest version of the same key.</summary>
    private static async Task<ReadOnlyMemory<byte>?> RefreshAsync(
        ResolvedRoute route,
        ReadOnlyMemory<byte> envelope,
        EnvelopeLayout layout,
        AssociatedData associatedData,
        CancellationToken cancellationToken)
    {
        if (!route.Provider.Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            return null;
        }

        var result = await ProviderCalls.RewrapAsync(
            route, envelope[layout.WrappedKey], associatedData, cancellationToken).ConfigureAwait(false);
        if (!result.IsChanged)
        {
            // Not a ternary operator: there null would become an empty ReadOnlyMemory, i.e. an envelope without a data key.
            return null;
        }

        // Without context binding the KMS rewraps on its side: the data key stays there, and the migration role may
        // have no permission to unwrap it.
        if (route.Provider.Capabilities.HasFlag(ProviderCapabilities.ContextBinding))
        {
            await VerifyAsync(route, result.WrappedKey, envelope, layout, associatedData, cancellationToken).ConfigureAwait(false);
        }

        return result.WrappedKey;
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
        byte[] wrapped;

        // The data key is zeroed before the verification, which may wait for the target.
        using (var key = await ProviderCalls.UnwrapAsync(
            source, envelope[layout.WrappedKey], associatedData, cancellationToken).ConfigureAwait(false))
        {
            CheckData(key, associatedData, envelope.Span, layout);
            wrapped = await ProviderCalls.WrapAsync(target, key, associatedData, cancellationToken).ConfigureAwait(false);
        }

        await VerifyAsync(target, wrapped, envelope, layout, associatedData, cancellationToken).ConfigureAwait(false);
        return wrapped;
    }

    /// <summary>
    /// Another data algorithm: decrypts the record and encrypts it with a new data key. The old key is never used with two
    /// algorithms.
    /// </summary>
    private static async Task<MigrationResult> ReencryptAsync(
        ResolvedRoute source,
        ResolvedRoute target,
        ReadOnlyMemory<byte> envelope,
        EnvelopeLayout layout,
        AssociatedData associatedData,
        EncryptionContext context,
        CancellationToken cancellationToken)
    {
        SensitiveBuffer plaintext;
        using (var oldKey = await ProviderCalls.UnwrapAsync(
            source, envelope[layout.WrappedKey], associatedData, cancellationToken).ConfigureAwait(false))
        {
            plaintext = EnvelopeEncryptor.Open(oldKey, associatedData, envelope.Span, layout);
        }

        byte[] result;
        EnvelopeLayout next;
        var targetData = AssociatedData.Create(context, target.AlgorithmId);
        using (plaintext)
        {
            using var key = SecretKey.Generate();
            var wrapped = await ProviderCalls.WrapAsync(target, key, targetData, cancellationToken).ConfigureAwait(false);
            (result, next) = EnvelopeEncryptor.Seal(target, key, wrapped, targetData, plaintext.Span);
        }

        await VerifyAsync(target, result.AsMemory(next.WrappedKey), result, next, targetData, cancellationToken)
            .ConfigureAwait(false);
        return new MigrationResult(MigrationAction.Reencrypted, result);
    }

    private static void CheckData(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> envelope, EnvelopeLayout layout)
    {
        using var plaintext = new SensitiveBuffer(envelope[layout.Ciphertext].Length);
        EnvelopeCipher.Open(key, associatedData, envelope, layout, plaintext.WritableSpan);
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
        CheckCommitment(key, associatedData, envelope.Span, layout);
    }

    private static void CheckCommitment(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> envelope, EnvelopeLayout layout)
    {
        if (!EnvelopeCipher.IsCommitted(key, associatedData, envelope, layout))
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderRejected, "the new wrapped key does not match the envelope.");
        }
    }

    private static MigrationResult CreateResult(
        ReadOnlyMemory<byte> envelope, EnvelopeLayout layout, ResolvedRoute target, ReadOnlyMemory<byte>? wrappedKey) =>
        wrappedKey is { } value
            ? new MigrationResult(MigrationAction.Rewrapped, ReplaceWrappedKey(envelope.Span, layout, target, value.Span))
            : new MigrationResult(MigrationAction.Unchanged, envelope);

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
        var next = EnvelopeEncryptor.WriteFrame(result, target, layout.AlgorithmId, wrappedKey, ciphertext.Length);
        source[layout.Nonce].CopyTo(result.AsSpan(next.Nonce));
        ciphertext.CopyTo(result.AsSpan(next.Ciphertext));
        source[layout.Tag].CopyTo(result.AsSpan(next.Tag));
        source[layout.Commitment].CopyTo(result.AsSpan(next.Commitment));
        return result;
    }
}
