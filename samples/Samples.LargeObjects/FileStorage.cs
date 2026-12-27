namespace Levante.Keyshift.Samples.LargeObjects;

/// <summary>
/// Keeps envelopes in files: <c>{tenant}/{object}/manifest</c> and <c>{tenant}/{object}/{version}/{part}</c>. It knows nothing about
/// encryption. Replace it with your object storage and, for the manifest, with a row of your database.
/// </summary>
internal sealed class FileStorage(string root)
{
    public Task WriteManifestAsync(Guid tenantId, Guid objectId, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken) =>
        WriteAsync(GetManifestPath(tenantId, objectId), envelope, cancellationToken);

    /// <returns>The envelope, or <see langword="null"/> if there is none.</returns>
    public Task<byte[]?> ReadManifestAsync(Guid tenantId, Guid objectId, int maxSize, CancellationToken cancellationToken) =>
        ReadAsync(GetManifestPath(tenantId, objectId), maxSize, cancellationToken);

    /// <summary>When the current version replaced the previous one.</summary>
    public DateTimeOffset GetManifestTime(Guid tenantId, Guid objectId) => File.GetLastWriteTimeUtc(GetManifestPath(tenantId, objectId));

    public Task WritePartAsync(
        Guid tenantId, Guid objectId, Guid version, long index, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken) =>
        WriteAsync(GetPartPath(tenantId, objectId, version, index), envelope, cancellationToken);

    /// <returns>The envelope, or <see langword="null"/> if there is none.</returns>
    public Task<byte[]?> ReadPartAsync(
        Guid tenantId, Guid objectId, Guid version, long index, int maxSize, CancellationToken cancellationToken) =>
        ReadAsync(GetPartPath(tenantId, objectId, version, index), maxSize, cancellationToken);

    /// <summary>Versions that have parts, with the time of the last write to each of them.</summary>
    public IReadOnlyList<(Guid Version, DateTimeOffset LastWrite)> GetVersions(Guid tenantId, Guid objectId)
    {
        var folder = new DirectoryInfo(GetObjectPath(tenantId, objectId));
        return folder.Exists
            ? [.. folder.EnumerateDirectories().Select(static x => (Guid.ParseExact(x.Name, "N"), (DateTimeOffset)x.LastWriteTimeUtc))]
            : [];
    }

    public void DeleteVersion(Guid tenantId, Guid objectId, Guid version) =>
        Directory.Delete(GetVersionPath(tenantId, objectId, version), recursive: true);

    /// <summary>Deletes the manifest first: an object without it does not exist, even if the deletion stops halfway.</summary>
    public void DeleteObject(Guid tenantId, Guid objectId)
    {
        var folder = GetObjectPath(tenantId, objectId);
        if (Directory.Exists(folder))
        {
            File.Delete(GetManifestPath(tenantId, objectId));
            Directory.Delete(folder, recursive: true);
        }
    }

    public string GetManifestPath(Guid tenantId, Guid objectId) => Path.Combine(GetObjectPath(tenantId, objectId), "manifest");

    public string GetPartPath(Guid tenantId, Guid objectId, Guid version, long index) =>
        Path.Combine(GetVersionPath(tenantId, objectId, version), $"{index}");

    private string GetObjectPath(Guid tenantId, Guid objectId) => Path.Combine(root, $"{tenantId:N}", $"{objectId:N}");

    private string GetVersionPath(Guid tenantId, Guid objectId, Guid version) =>
        Path.Combine(GetObjectPath(tenantId, objectId), $"{version:N}");

    /// <summary>Under the final name there is either the whole file or the previous one.</summary>
    private static async Task WriteAsync(string path, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporary = $"{path}.{Guid.NewGuid():N}.tmp";
        try
        {
            await using (var file = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None, 0, useAsync: true))
            {
                await file.WriteAsync(content, cancellationToken);

                // The content of the parts is on the disk before the manifest is written. The names in the folder are not flushed: after a
                // power failure a part may be missing, and the object is then refused.
                file.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private static async Task<byte[]?> ReadAsync(string path, int maxSize, CancellationToken cancellationToken)
    {
        try
        {
            await using var file = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, 0, useAsync: true);

            // Whoever can write to the storage must not make the application read a file of any size into memory.
            if (file.Length > maxSize)
            {
                throw new InvalidDataException("A stored record is larger than possible.");
            }

            var content = new byte[file.Length];
            await file.ReadExactlyAsync(content, cancellationToken);
            return content;
        }
        catch (Exception exception) when (exception is FileNotFoundException or DirectoryNotFoundException)
        {
            return null;
        }
    }
}
