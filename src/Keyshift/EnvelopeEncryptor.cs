using System.Buffers;
using System.Text;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;

namespace Levante.Keyshift;

/// <inheritdoc cref="IEnvelopeEncryptor"/>
internal sealed class EnvelopeEncryptor(PolicySnapshotHolder policies, KeyshiftTelemetry telemetry) : IEnvelopeEncryptor
{
    private const string EncryptBatch = "encrypt_batch";
    private const string DecryptBatch = "decrypt_batch";

    private static readonly int MaxOverhead = EnvelopeWriter.GetSize(
        EnvelopeFormat.MaxIdSize,
        EnvelopeFormat.MaxIdSize,
        EnvelopeFormat.MaxWrappedKeySize,
        EnvelopeFormat.MaxPlaintextSize) - EnvelopeFormat.MaxPlaintextSize;

    public async Task<byte[]> EncryptAsync(
        ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default)
    {
        byte[]? envelope = null;
        await EncryptCoreAsync(
            plaintext, context, size => envelope = GC.AllocateUninitializedArray<byte>(size), cancellationToken)
            .ConfigureAwait(false);
        return envelope!;
    }

    public async Task<int> EncryptAsync(
        ReadOnlyMemory<byte> plaintext,
        EncryptionContext context,
        IBufferWriter<byte> destination,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var size = await EncryptCoreAsync(plaintext, context, destination.GetMemory, cancellationToken).ConfigureAwait(false);
        destination.Advance(size);
        return size;
    }

    public async Task<IReadOnlyList<EncryptItemResult>> EncryptBatchAsync(
        IReadOnlyList<EncryptBatchItem> items, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start(EncryptBatch);
        BatchEntry[] entries = [];
        try
        {
            entries = EnvelopeBatch.CreateEntries(items);
            cancellationToken.ThrowIfCancellationRequested();
            var calls = new BatchCalls();
            var policy = policies.Current;
            foreach (var entry in entries)
            {
                entry.PrepareNew(policy);
            }

            foreach (var group in entries.Where(static x => x.Error is null).GroupBy(static x => x.Target!))
            {
                await calls.WrapAsync(group.Key, group, cancellationToken).ConfigureAwait(false);
                foreach (var entry in group.Where(static x => x.Error is null))
                {
                    entry.Encrypt();
                }
            }

            telemetry.RecordBatch(operation, EncryptBatch, entries);
            return Array.ConvertAll(
                entries, static x => x.Error is { } error ? new EncryptItemResult(error) : new EncryptItemResult(x.Envelope));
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

    public async Task<SensitiveBuffer> DecryptAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start("decrypt");
        try
        {
            var layout = EnvelopeReader.Read(envelope.Span);
            var (route, isWriteRoute) = policies.Current.ResolveRead(context, envelope.Span, layout);
            operation.SetRoute(route.Provider.ProviderId, isWriteRoute);

            var associatedData = AssociatedData.Create(context, layout.AlgorithmId);
            using var key = await ProviderCalls.UnwrapAsync(
                route, envelope[layout.WrappedKey], associatedData, cancellationToken).ConfigureAwait(false);

            return Open(key, associatedData, envelope.Span, layout);
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
    }

    public async Task<DecryptBatchResult> DecryptBatchAsync(
        IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default)
    {
        using var operation = telemetry.Start(DecryptBatch);
        BatchEntry[] entries = [];
        var plaintexts = new Dictionary<BatchEntry, SensitiveBuffer>();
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

            foreach (var group in entries.Where(static x => x.Error is null).GroupBy(static x => x.Source!))
            {
                await calls.UnwrapAsync(group.Key, group, static x => x.WrappedKey, cancellationToken).ConfigureAwait(false);
                foreach (var entry in group.Where(static x => x.Error is null))
                {
                    try
                    {
                        plaintexts.Add(entry, Open(entry.Key, entry.AssociatedData, entry.Envelope.Span, entry.Layout));
                        entry.Dispose();
                    }
                    catch (KeyshiftException exception)
                    {
                        entry.Fail(exception);
                    }
                }
            }

            telemetry.RecordBatch(operation, DecryptBatch, entries);
            return new DecryptBatchResult(
                Array.ConvertAll(entries, x => x.Error is { } error ? new DecryptItemResult(error) : new DecryptItemResult(plaintexts[x])));
        }
        catch (Exception exception)
        {
            foreach (var plaintext in plaintexts.Values)
            {
                plaintext.Dispose();
            }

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

    public int GetMaxEnvelopeSize(int plaintextLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(plaintextLength);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(plaintextLength, EnvelopeFormat.MaxPlaintextSize);
        return plaintextLength + MaxOverhead;
    }

    internal static SensitiveBuffer Open(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> envelope, EnvelopeLayout layout)
    {
        var plaintext = new SensitiveBuffer(envelope[layout.Ciphertext].Length);
        try
        {
            EnvelopeCipher.Open(key, associatedData, envelope, layout, plaintext.WritableSpan);
            return plaintext;
        }
        catch
        {
            plaintext.Dispose();
            throw;
        }
    }

    /// <summary>
    /// Performs the wrap first, so the exact envelope size is known before encryption: the buffer is allocated once,
    /// and if the KMS fails, no encryption takes place.
    /// </summary>
    private async Task<int> EncryptCoreAsync(
        ReadOnlyMemory<byte> plaintext,
        EncryptionContext context,
        Func<int, Memory<byte>> allocate,
        CancellationToken cancellationToken)
    {
        using var operation = telemetry.Start("encrypt");
        try
        {
            var route = policies.Current.ResolveWrite(context, plaintext.Length);
            operation.SetRoute(route.Provider.ProviderId, isWriteRoute: true);

            var associatedData = AssociatedData.Create(context, route.AlgorithmId);
            using var key = SecretKey.Generate();
            var wrapped = await ProviderCalls.WrapAsync(route, key, associatedData, cancellationToken).ConfigureAwait(false);

            var size = EnvelopeWriter.GetSize(
                route.Provider.ProviderId.Length, route.KeyId.Length, wrapped.Length, plaintext.Length);
            var envelope = allocate(size).Span[..size];
            var layout = WriteFrame(envelope, route, route.AlgorithmId, wrapped, plaintext.Length);
            EnvelopeCipher.Seal(key, associatedData, plaintext.Span, envelope, layout);
            return size;
        }
        catch (Exception exception)
        {
            operation.Fail(exception);
            throw;
        }
    }

    /// <summary>Encrypts the data into a new envelope of the route.</summary>
    internal static (byte[] Envelope, EnvelopeLayout Layout) Seal(
        ResolvedRoute route,
        SecretKey key,
        ReadOnlySpan<byte> wrappedKey,
        AssociatedData associatedData,
        ReadOnlySpan<byte> plaintext)
    {
        var envelope = GC.AllocateUninitializedArray<byte>(EnvelopeWriter.GetSize(
            route.Provider.ProviderId.Length, route.KeyId.Length, wrappedKey.Length, plaintext.Length));
        var layout = WriteFrame(envelope, route, route.AlgorithmId, wrappedKey, plaintext.Length);
        EnvelopeCipher.Seal(key, associatedData, plaintext, envelope, layout);
        return (envelope, layout);
    }

    /// <summary>Writes the envelope headers and route.</summary>
    internal static EnvelopeLayout WriteFrame(
        Span<byte> envelope, ResolvedRoute route, int algorithmId, ReadOnlySpan<byte> wrappedKey, int ciphertextLength)
    {
        Span<byte> ids = stackalloc byte[2 * EnvelopeFormat.MaxIdSize];
        var provider = ids[..Encoding.ASCII.GetBytes(route.Provider.ProviderId, ids)];
        var key = ids[provider.Length..];
        key = key[..Encoding.ASCII.GetBytes(route.KeyId, key)];
        return EnvelopeWriter.WriteFrame(envelope, algorithmId, provider, key, wrappedKey, ciphertextLength);
    }
}
