using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift;

/// <summary>Limits of a single batch.</summary>
public static class EnvelopeBatch
{
    /// <summary>Maximum number of records in a batch.</summary>
    public const int MaxCount = 128;

    /// <summary>Maximum total length of the envelopes in a batch, or of the data to encrypt: 32 MiB.</summary>
    public const int MaxTotalSize = 32 * 1024 * 1024;

    /// <summary>Checks the limits and copies the list, so a later change of it does not affect the operation.</summary>
    internal static BatchEntry[] CreateEntries(IReadOnlyList<EnvelopeBatchItem> items) =>
        CreateEntries(items, static x => new BatchEntry(x), static x => x.Envelope.Length, "envelopes");

    /// <summary>The same for data that has no envelope yet.</summary>
    internal static BatchEntry[] CreateEntries(IReadOnlyList<EncryptBatchItem> items) => CreateEntries(
        items,
        static x => new BatchEntry(new EnvelopeBatchItem(default, x.Context)) { NewData = x.Plaintext },
        static x => x.NewData.Length,
        "data");

    /// <summary>The same for values of a search index.</summary>
    internal static SearchIndexEntry[] CreateEntries(IReadOnlyList<SearchIndexItem> items) =>
        CreateEntries(items, static x => new SearchIndexEntry(x), static x => x.Size, "values");

    private static TEntry[] CreateEntries<T, TEntry>(
        IReadOnlyList<T> items, Func<T, TEntry> create, Func<TEntry, long> getSize, string content)
    {
        ArgumentNullException.ThrowIfNull(items);
        if (items.Count > MaxCount)
        {
            throw new ArgumentException("LKS5005: a batch must have at most 128 records.", nameof(items));
        }

        TEntry[] entries = [.. items.Select(create)];
        return entries.Sum(getSize) <= MaxTotalSize
            ? entries
            : throw new ArgumentException($"LKS5006: the {content} of a batch must take at most 32 MiB in total.", nameof(items));
    }
}

/// <summary>Record to encrypt in a batch.</summary>
/// <param name="Plaintext">Data.</param>
/// <param name="Context">Context of this record.</param>
public readonly record struct EncryptBatchItem(ReadOnlyMemory<byte> Plaintext, EncryptionContext Context);

/// <summary>Result of encrypting one record: either the envelope or an error.</summary>
public sealed class EncryptItemResult
{
    /// <summary>Creates the result of an encrypted record.</summary>
    /// <param name="envelope">New envelope.</param>
    public EncryptItemResult(ReadOnlyMemory<byte> envelope) => Envelope = envelope;

    /// <summary>Creates the result of a failed record.</summary>
    /// <param name="error">Why the record failed.</param>
    public EncryptItemResult(KeyshiftException error)
    {
        ArgumentNullException.ThrowIfNull(error);
        Error = error;
    }

    /// <summary>Whether the record was encrypted.</summary>
    [MemberNotNullWhen(true, nameof(Envelope))]
    [MemberNotNullWhen(false, nameof(Error))]
    public bool IsSuccess => Error is null;

    /// <summary>Opaque envelope for storage, or <see langword="null"/> if the record failed.</summary>
    public ReadOnlyMemory<byte>? Envelope { get; }

    /// <summary>
    /// The same error that <see cref="IEnvelopeEncryptor.EncryptAsync(ReadOnlyMemory{byte}, EncryptionContext, CancellationToken)"/>
    /// would throw for this record.
    /// </summary>
    public KeyshiftException? Error { get; }
}

/// <summary>Record of a batch.</summary>
/// <param name="Envelope">Envelope with an allowed read route.</param>
/// <param name="Context">Context of this record.</param>
public readonly record struct EnvelopeBatchItem(ReadOnlyMemory<byte> Envelope, EncryptionContext Context);

/// <summary>Decrypted records in the order of the request. Dispose zeroes the data of all of them.</summary>
public sealed class DecryptBatchResult : IReadOnlyList<DecryptItemResult>, IDisposable
{
    private readonly DecryptItemResult[] _items;

    /// <summary>Creates a result. The SDK returns ready results, so this is needed only for a test double.</summary>
    /// <param name="items">Results in the order of the request. The list is copied, the data now belongs to this object.</param>
    public DecryptBatchResult(IReadOnlyList<DecryptItemResult> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        _items = [.. items];
        if (_items.Contains(null))
        {
            throw new ArgumentException("A result of a record must not be null.", nameof(items));
        }
    }

    /// <inheritdoc/>
    public int Count => _items.Length;

    /// <inheritdoc/>
    public DecryptItemResult this[int index] => _items[index];

    /// <inheritdoc/>
    public IEnumerator<DecryptItemResult> GetEnumerator() => _items.AsEnumerable().GetEnumerator();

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
public sealed class DecryptItemResult
{
    /// <summary>Creates the result of a decrypted record.</summary>
    /// <param name="plaintext">Decrypted data.</param>
    public DecryptItemResult(SensitiveBuffer plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        Plaintext = plaintext;
    }

    /// <summary>Creates the result of a failed record.</summary>
    /// <param name="error">Why the record failed.</param>
    public DecryptItemResult(KeyshiftException error)
    {
        ArgumentNullException.ThrowIfNull(error);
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
public sealed class MigrateItemResult
{
    /// <summary>Creates the result of a processed record.</summary>
    /// <param name="result">What was done and the resulting envelope.</param>
    public MigrateItemResult(MigrationResult result) => Result = result;

    /// <summary>Creates the result of a failed record.</summary>
    /// <param name="error">Why the record failed.</param>
    public MigrateItemResult(KeyshiftException error)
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
