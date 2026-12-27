using System.Security.Cryptography;

namespace Levante.Keyshift.Samples.LargeObjects;

/// <summary>
/// Stores an object of any size as ordinary records: parts and a manifest. The memory it takes does not depend on the size of the
/// object. The caller has checked that the user may access this object of this tenant.
/// </summary>
internal sealed class LargeObjectStore(
    IEnvelopeEncryptor encryptor, FileStorage storage, int partSize = LargeObjectStore.DefaultPartSize)
{
    public const string ManifestPurpose = "document-manifest";
    public const string PartPurpose = "document-part";
    public const int DefaultPartSize = 1024 * 1024;

    /// <summary>Data of one batch: 8 parts of 1 MiB go in one request to the KMS.</summary>
    private const int BatchSize = 8 * 1024 * 1024;

    // A manifest with another size would be saved and then refused by every read.
    private readonly int _partSize = partSize is > 0 and <= EnvelopeFormat.MaxPlaintextSize
        ? partSize
        : throw new ArgumentOutOfRangeException(nameof(partSize));

    /// <summary>
    /// Writes a new version. Until the manifest is stored, readers get the previous one. After an error the parts already written stay
    /// in the storage unused: <see cref="CleanAsync"/> deletes them once the object has a manifest.
    /// </summary>
    /// <exception cref="KeyshiftException">A part or the manifest cannot be encrypted.</exception>
    public async Task<ObjectManifest> WriteAsync(Guid tenantId, Guid objectId, Stream source, CancellationToken cancellationToken)
    {
        var version = Guid.NewGuid();
        var length = 0L;

        // Pinned: the garbage collector does not leave copies of the plaintext behind.
        var buffer = GC.AllocateUninitializedArray<byte>(GetPartsPerBatch(_partSize) * _partSize, pinned: true);
        try
        {
            int read;
            do
            {
                read = await source.ReadAtLeastAsync(buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken);
                await WritePartsAsync(tenantId, objectId, version, length / _partSize, buffer.AsMemory(0, read), cancellationToken);
                length += read;
            }
            while (read == buffer.Length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }

        var manifest = new ObjectManifest(version, length, _partSize);
        var envelope = await encryptor.EncryptAsync(manifest.ToBytes(), CreateManifestContext(tenantId, objectId), cancellationToken);
        await storage.WriteManifestAsync(tenantId, objectId, envelope, cancellationToken);
        return manifest;
    }

    /// <summary>
    /// Writes the bytes from <paramref name="offset"/> to <paramref name="destination"/>. Only verified bytes get there, but after an
    /// error they are not all: use the result only when the method has completed.
    /// </summary>
    /// <param name="tenantId">Tenant.</param>
    /// <param name="objectId">Object.</param>
    /// <param name="destination">Receives the data.</param>
    /// <param name="offset">First byte.</param>
    /// <param name="count">Number of bytes, or <see langword="null"/> to read to the end.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <exception cref="FileNotFoundException">There is no such object.</exception>
    /// <exception cref="InvalidDataException">A part is missing or has a wrong length.</exception>
    /// <exception cref="KeyshiftException">A record is damaged or belongs to another place, or the KMS refused.</exception>
    public async Task ReadAsync(
        Guid tenantId, Guid objectId, Stream destination, long offset, long? count, CancellationToken cancellationToken)
    {
        var manifest = await ReadManifestAsync(tenantId, objectId, cancellationToken);
        ArgumentOutOfRangeException.ThrowIfNegative(offset);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(offset, manifest.Length);
        ArgumentOutOfRangeException.ThrowIfNegative(count ?? 0, nameof(count));

        var end = offset + Math.Min(count ?? long.MaxValue, manifest.Length - offset);
        var partsPerBatch = GetPartsPerBatch(manifest.PartSize);
        while (offset < end)
        {
            var first = offset / manifest.PartSize;
            var last = first + Math.Min(((end - 1) / manifest.PartSize) - first, partsPerBatch - 1);
            using var parts = await ReadPartsAsync(tenantId, objectId, manifest, first, last, cancellationToken);
            for (var i = 0; i < parts.Count; i++)
            {
                var index = first + i;
                var content = (parts[i].Plaintext ?? throw parts[i].Error!).Memory;

                // The context proves the place of the part. The length proves that it was written with this manifest.
                if (content.Length != manifest.GetPartLength(index))
                {
                    throw new InvalidDataException("A part has a wrong length.");
                }

                var start = (int)(offset - (index * manifest.PartSize));
                var size = (int)Math.Min(content.Length - start, end - offset);
                await destination.WriteAsync(content.Slice(start, size), cancellationToken);
                offset += size;
            }
        }
    }

    /// <summary>
    /// Deletes versions that the manifest does not name: old ones and those whose write has failed. Run it from a background job. Nothing
    /// is deleted until the manifest itself is older than <paramref name="minAge"/>: a version may be old, but replaced only now.
    /// </summary>
    /// <param name="tenantId">Tenant.</param>
    /// <param name="objectId">Object.</param>
    /// <param name="minAge">Longer than any write or read of an object takes, and than the backups of the manifests are kept.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Number of deleted versions.</returns>
    /// <exception cref="FileNotFoundException">There is no manifest. Nothing is deleted: it may be restored from a backup.</exception>
    public async Task<int> CleanAsync(Guid tenantId, Guid objectId, TimeSpan minAge, CancellationToken cancellationToken)
    {
        // In this order a version that becomes current, or is replaced, in between is not deleted.
        var versions = storage.GetVersions(tenantId, objectId);
        var manifest = await ReadManifestAsync(tenantId, objectId, cancellationToken);
        var limit = DateTimeOffset.UtcNow - minAge;
        if (storage.GetManifestTime(tenantId, objectId) > limit)
        {
            return 0;
        }

        var count = 0;
        foreach (var (version, _) in versions.Where(x => x.Version != manifest.Version && x.LastWrite <= limit))
        {
            storage.DeleteVersion(tenantId, objectId, version);
            count++;
        }

        return count;
    }

    /// <summary>
    /// Deletes the object with all its versions. A write that is running at the same time could bring it back: stop writes first.
    /// </summary>
    public void Delete(Guid tenantId, Guid objectId) => storage.DeleteObject(tenantId, objectId);

    public static EncryptionContext CreateManifestContext(Guid tenantId, Guid objectId) =>
        EncryptionContext.Create(tenantId, ManifestPurpose, $"{objectId}");

    public static EncryptionContext CreatePartContext(Guid tenantId, Guid objectId, Guid version, long index) =>
        EncryptionContext.Create(tenantId, PartPurpose, $"{objectId}/{version}/{index}");

    private static int GetPartsPerBatch(int partSize) => Math.Clamp(BatchSize / partSize, 1, EnvelopeBatch.MaxCount);

    private async Task WritePartsAsync(
        Guid tenantId, Guid objectId, Guid version, long first, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
    {
        var items = new List<EncryptBatchItem>();
        for (var start = 0; start < content.Length; start += _partSize)
        {
            var part = content.Slice(start, Math.Min(_partSize, content.Length - start));
            items.Add(new EncryptBatchItem(part, CreatePartContext(tenantId, objectId, version, first + items.Count)));
        }

        var results = await encryptor.EncryptBatchAsync(items, cancellationToken);
        for (var i = 0; i < results.Count; i++)
        {
            var envelope = results[i].Envelope ?? throw results[i].Error!;
            await storage.WritePartAsync(tenantId, objectId, version, first + i, envelope, cancellationToken);
        }
    }

    private async Task<DecryptBatchResult> ReadPartsAsync(
        Guid tenantId, Guid objectId, ObjectManifest manifest, long first, long last, CancellationToken cancellationToken)
    {
        var maxSize = encryptor.GetMaxEnvelopeSize(manifest.PartSize);
        var items = new List<EnvelopeBatchItem>();
        for (var index = first; index <= last; index++)
        {
            var envelope = await storage.ReadPartAsync(tenantId, objectId, manifest.Version, index, maxSize, cancellationToken)
                ?? throw new InvalidDataException("A part is missing.");
            items.Add(new EnvelopeBatchItem(envelope, CreatePartContext(tenantId, objectId, manifest.Version, index)));
        }

        return await encryptor.DecryptBatchAsync(items, cancellationToken);
    }

    private async Task<ObjectManifest> ReadManifestAsync(Guid tenantId, Guid objectId, CancellationToken cancellationToken)
    {
        var maxSize = encryptor.GetMaxEnvelopeSize(ObjectManifest.MaxSize);
        var envelope = await storage.ReadManifestAsync(tenantId, objectId, maxSize, cancellationToken)
            ?? throw new FileNotFoundException("There is no such object.");
        using var content = await encryptor.DecryptAsync(envelope, CreateManifestContext(tenantId, objectId), cancellationToken);
        return ObjectManifest.Parse(content.Span);
    }
}
