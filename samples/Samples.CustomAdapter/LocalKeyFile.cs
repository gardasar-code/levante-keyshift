using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Samples.CustomAdapter;

/// <summary>
/// The "KMS" of the sample: a text file with a line <c>name:version:key</c> for each version of a key, the key is 64 hexadecimal
/// digits. Not for production: see <see cref="LocalFileKeyWrappingProvider"/>.
/// </summary>
public static class LocalKeyFile
{
    internal const int MaxSize = 1024 * 1024;

    /// <summary>
    /// Adds a new random version of a key: version 1 creates the key, the next ones rotate it. Old versions stay for reading.
    /// </summary>
    /// <remarks>
    /// <para>In a real KMS this is a command of its administrator, and the adapter has no permission for it. Here run it as the user
    /// of the service: the new file belongs to whoever runs it. The permissions of the existing file are kept on Linux and macOS,
    /// its owner and group are not: if the group may read the file, a rotation by another user gives the keys to the group of that
    /// user and takes them from the service.</para>
    /// <para>The file is replaced as a whole, so the adapter never sees half of it. On Windows the replacement can fail while the
    /// adapter reads the file: repeat it. A read at that moment can fail too, also with denied access.</para>
    /// <para>The directory is not flushed: after a power failure right after the call the old file may come back, and records
    /// already written with the new version become unreadable.</para>
    /// </remarks>
    /// <param name="path">Path of the file. A missing file is created, readable only by the current user on Linux and macOS.</param>
    /// <param name="keyId">Logical key name.</param>
    /// <exception cref="ArgumentException">The name is invalid.</exception>
    /// <exception cref="InvalidDataException">The existing file is damaged, or there is no room for one more version.</exception>
    /// <exception cref="UnauthorizedAccessException">Access is denied. On Windows also when the file is being read.</exception>
    /// <exception cref="IOException">
    /// The path is a symbolic link, the file cannot be written, or another rotation is running. An interrupted one leaves a <c>.new</c> file: delete it.
    /// </exception>
    public static void AddKeyVersion(string path, string keyId)
    {
        ArgumentException.ThrowIfNullOrEmpty(path);
        if (!LocalFileKmsServiceCollectionExtensions.IsValidKeyId(keyId))
        {
            throw new ArgumentException("The key name does not match [a-z][a-z0-9-]{0,62}.", nameof(keyId));
        }

        // The replacement would put a regular file in place of the link and leave its target without the new version.
        if (new FileInfo(path).LinkTarget is not null)
        {
            throw new IOException("The key file must not be a symbolic link.");
        }

        var options = new FileStreamOptions
        {
            // CreateNew also keeps out a second rotation: it would lose the version added by the first one.
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Share = FileShare.None,
            BufferSize = 0,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        var temporary = path + ".new";
        var stream = new FileStream(temporary, options);
        try
        {
            using (stream)
            {
                WriteWithNewVersion(stream, path, keyId);
                if (!OperatingSystem.IsWindows() && File.Exists(path))
                {
                    File.SetUnixFileMode(stream.SafeFileHandle, File.GetUnixFileMode(path));
                }

                stream.Flush(flushToDisk: true);
            }

            File.Move(temporary, path, overwrite: true);
        }
        catch
        {
            File.Delete(temporary);
            throw;
        }
    }

    /// <summary>Reads the whole file. The caller disposes the result, which zeroes the keys.</summary>
    /// <exception cref="IOException">The file is missing or cannot be read.</exception>
    /// <exception cref="UnauthorizedAccessException">Access to the file is denied.</exception>
    /// <exception cref="InvalidDataException">The file is too large.</exception>
    internal static async Task<LocalKeyFileContent> ReadAsync(string path, CancellationToken cancellationToken)
    {
        // Opening a file takes no token. Without a buffer in the stream there is no copy of the keys that cannot be zeroed.
        cancellationToken.ThrowIfCancellationRequested();
        var stream = new FileStream(
            path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete, bufferSize: 0, FileOptions.Asynchronous);
        await using (stream.ConfigureAwait(false))
        {
            return await ReadAsync(stream, AllocateBuffer(stream.Length), cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Fills the buffer from the stream. The buffer is zeroed when the read fails halfway or is canceled.</summary>
    internal static async Task<LocalKeyFileContent> ReadAsync(Stream stream, byte[] buffer, CancellationToken cancellationToken)
    {
        try
        {
            await stream.ReadExactlyAsync(buffer, cancellationToken).ConfigureAwait(false);
            return new LocalKeyFileContent(buffer);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(buffer);
            throw;
        }
    }

    private static void WriteWithNewVersion(FileStream target, string path, string keyId)
    {
        var version = 1;
        if (File.Exists(path))
        {
            using var source = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, bufferSize: 0);
            var buffer = AllocateBuffer(source.Length);
            using var content = new LocalKeyFileContent(buffer);
            source.ReadExactly(buffer);
            version = content.GetLatestVersion(keyId) is < int.MaxValue and var latest ? latest + 1 : throw NoRoom();
            target.Write(buffer);
        }

        Span<byte> key = stackalloc byte[LocalKeyFileContent.KeySize];
        Span<byte> digits = stackalloc byte[LocalKeyFileContent.KeySize * 2];
        try
        {
            RandomNumberGenerator.Fill(key);
            Convert.TryToHexStringLower(key, digits, out _);
            target.Write(Encoding.ASCII.GetBytes(FormattableString.Invariant($"{keyId}:{version}:")));
            target.Write(digits);
            target.Write("\n"u8);
            if (target.Length > MaxSize)
            {
                // The adapter would refuse such a file, and with it every key.
                throw NoRoom();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(digits);
        }
    }

    private static InvalidDataException NoRoom() => new("The key file has no room for one more version.");

    /// <summary>The garbage collector does not move a pinned array, so it leaves no copies of the keys behind.</summary>
    private static byte[] AllocateBuffer(long size) => size <= MaxSize
        ? GC.AllocateArray<byte>((int)size, pinned: true)
        : throw new InvalidDataException("The key file is too large.");
}
