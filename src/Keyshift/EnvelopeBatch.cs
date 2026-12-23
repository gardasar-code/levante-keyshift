using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift;

/// <summary>Limits of a single batch.</summary>
public static class EnvelopeBatch
{
    /// <summary>Maximum number of records in a batch.</summary>
    public const int MaxCount = 128;

    /// <summary>Maximum total length of the envelopes in a batch: 32 MiB.</summary>
    public const int MaxTotalSize = 32 * 1024 * 1024;

    /// <summary>Checks the limits and copies the list, so a later change of it does not affect the operation.</summary>
    internal static BatchEntry[] CreateEntries(IReadOnlyList<EnvelopeBatchItem> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        if (items.Count > MaxCount)
        {
            throw new ArgumentException("LKS5005: a batch must have at most 128 records.", nameof(items));
        }

        BatchEntry[] entries = [.. items.Select(static x => new BatchEntry(x))];
        return entries.Sum(static x => (long)x.Envelope.Length) <= MaxTotalSize
            ? entries
            : throw new ArgumentException("LKS5006: the envelopes of a batch must take at most 32 MiB in total.", nameof(items));
    }
}

/// <summary>Record of a batch.</summary>
/// <param name="Envelope">Envelope with an allowed read route.</param>
/// <param name="Context">Context of this record.</param>
public readonly record struct EnvelopeBatchItem(ReadOnlyMemory<byte> Envelope, EncryptionContext Context);

/// <summary>Decrypted records in the order of the request. Dispose zeroes the data of all of them.</summary>
public sealed class DecryptBatchResult : IReadOnlyList<DecryptBatchItem>, IDisposable
{
    private readonly DecryptBatchItem[] _items;

    internal DecryptBatchResult(DecryptBatchItem[] items) => _items = items;

    /// <inheritdoc/>
    public int Count => _items.Length;

    /// <inheritdoc/>
    public DecryptBatchItem this[int index] => _items[index];

    /// <inheritdoc/>
    public IEnumerator<DecryptBatchItem> GetEnumerator() => _items.AsEnumerable().GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>Zeroes the data of all records.</summary>
    public void Dispose()
    {
        foreach (var item in _items)
        {
            item.Plaintext?.Dispose();
        }
    }
}

/// <summary>Result of decrypting one record: either the data or an error.</summary>
public sealed class DecryptBatchItem
{
    internal DecryptBatchItem(SensitiveBuffer? plaintext, KeyshiftException? error)
    {
        Plaintext = plaintext;
        Error = error;
    }

    /// <summary>Whether the record was decrypted.</summary>
    [MemberNotNullWhen(true, nameof(Plaintext))]
    [MemberNotNullWhen(false, nameof(Error))]
    public bool IsSuccess => Error is null;

    /// <summary>Decrypted data. Disposed together with the batch.</summary>
    public SensitiveBuffer? Plaintext { get; }

    /// <summary>The same error that <see cref="IEnvelopeEncryptor.DecryptAsync"/> would throw for this record.</summary>
    public KeyshiftException? Error { get; }
}

/// <summary>Result of migrating one record: either the result or an error.</summary>
public sealed class MigrateBatchItem
{
    /// <summary>Creates the result of a processed record.</summary>
    /// <param name="result">What was done and the resulting envelope.</param>
    public MigrateBatchItem(MigrationResult result) => Result = result;

    /// <summary>Creates the result of a failed record.</summary>
    /// <param name="error">Why the record failed.</param>
    public MigrateBatchItem(KeyshiftException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        Error = error;
    }

    /// <summary>Whether the record was processed. Its envelope may be unchanged.</summary>
    [MemberNotNullWhen(true, nameof(Result))]
    [MemberNotNullWhen(false, nameof(Error))]
    public bool IsSuccess => Error is null;

    /// <summary>What was done and the resulting envelope.</summary>
    public MigrationResult? Result { get; }

    /// <summary>The same error that <see cref="IEnvelopeMigrator.MigrateAsync"/> would throw for this record.</summary>
    public KeyshiftException? Error { get; }
}
