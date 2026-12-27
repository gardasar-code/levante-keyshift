using System.Buffers;
using System.ComponentModel;
using System.Diagnostics;
using System.Formats.Tar;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Levante.Keyshift.Samples.PartnerExport;

/// <summary>
/// Decrypts records one by one and passes them to <c>age</c> as a tar archive. The plaintext is only in the memory of the two
/// processes, not on the disk.
/// </summary>
internal sealed class PartnerExporter(IEnvelopeEncryptor encryptor, AgeProgram age)
{
    private static readonly SearchValues<char> NameCharacters =
        SearchValues.Create("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_");

    /// <summary>
    /// Writes the export. The file gets its name only when it is complete: after any error there is no file at
    /// <paramref name="destination"/>.
    /// </summary>
    /// <returns>Number of records.</returns>
    /// <exception cref="KeyshiftException">A record cannot be decrypted. It stops the whole export.</exception>
    /// <exception cref="AgeException"><c>age</c> did not encrypt the export.</exception>
    /// <exception cref="IOException">The file already exists or cannot be written.</exception>
    public async Task<long> ExportAsync(
        IAsyncEnumerable<ExportRecord> records,
        PartnerRecipient recipient,
        Guid exportId,
        string destination,
        CancellationToken cancellationToken)
    {
        if (File.Exists(destination))
        {
            throw new IOException("The export file already exists.");
        }

        // If the application itself is killed, this file stays. It is encrypted and has no end, delete it.
        var temporary = $"{destination}.{Guid.NewGuid():N}.part";
        try
        {
            long count;
            await using (var file = CreateFile(temporary))
            {
                count = await EncryptAsync(records, recipient, exportId, file, cancellationToken);
                file.Flush(flushToDisk: true);
            }

            cancellationToken.ThrowIfCancellationRequested();
            File.Move(temporary, destination, overwrite: false);
            return count;
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    private async Task<long> EncryptAsync(
        IAsyncEnumerable<ExportRecord> records,
        PartnerRecipient recipient,
        Guid exportId,
        FileStream file,
        CancellationToken cancellationToken)
    {
        using var process = age.StartEncryption(recipient);
        var output = CopyOutputAsync(process, file);
        var errors = process.StandardError.ReadToEndAsync(CancellationToken.None);

        // Killing the process ends every pending read and write of its pipes.
        await using var registration = cancellationToken.UnsafeRegister(static x => Kill((Process)x!), process);
        try
        {
            var count = await WriteArchiveAsync(records, exportId, process.StandardInput.BaseStream, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();

            // For age the end of stdin means a complete export. This is the only place that closes it while age is running.
            process.StandardInput.Close();
            await output;
            await process.WaitForExitAsync(cancellationToken);
            return process.ExitCode == 0 ? count : throw new AgeException($"age stopped with code {process.ExitCode}: {await errors}");
        }
        catch (Exception exception)
        {
            var isBrokenPipe = exception is IOException && await HasExitedAsync(process);
            Kill(process);
            await process.WaitForExitAsync(CancellationToken.None);

            // Without an exception: the file must not be closed and deleted while it is being written.
            await Task.WhenAny(output);
            cancellationToken.ThrowIfCancellationRequested();

            // A failed write to the disk is the cause, the broken pipe is its consequence.
            await output;
            if (isBrokenPipe && process.ExitCode != 0)
            {
                throw new AgeException($"age stopped with code {process.ExitCode}: {await errors}", exception);
            }

            throw;
        }
    }

    private async Task<long> WriteArchiveAsync(
        IAsyncEnumerable<ExportRecord> records, Guid exportId, Stream stream, CancellationToken cancellationToken)
    {
        await using var archive = new TarWriter(stream, TarEntryFormat.Pax, leaveOpen: true);
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        await foreach (var record in records.WithCancellation(cancellationToken))
        {
            if (record.Name.Length is 0 or > 100 || record.Name.AsSpan().ContainsAnyExcept(NameCharacters))
            {
                // Otherwise a name such as ../x would write outside the folder of the partner.
                throw new ArgumentException("The name of a record has forbidden characters.", nameof(records));
            }

            if (!names.Add(record.Name))
            {
                // The partner would get one file instead of two.
                throw new ArgumentException("Two records have the same name.", nameof(records));
            }

            using var plaintext = await encryptor.DecryptAsync(record.Envelope, record.Context, cancellationToken);
            await WriteEntryAsync(archive, $"records/{record.Name}", plaintext.Memory, cancellationToken);
        }

        // The number of records is known only now, so the manifest is the last file.
        var manifest = JsonSerializer.SerializeToUtf8Bytes(new ExportManifest(exportId, names.Count), JsonSerializerOptions.Web);
        await WriteEntryAsync(archive, ExportManifest.FileName, manifest, cancellationToken);
        return names.Count;
    }

    private static async Task WriteEntryAsync(
        TarWriter archive, string name, ReadOnlyMemory<byte> content, CancellationToken cancellationToken)
    {
        // The stream reads the same array: no copy that would stay in memory after the record is released.
        MemoryMarshal.TryGetArray(content, out var array);
        using var data = new MemoryStream(array.Array ?? [], array.Offset, array.Count, writable: false);
        await archive.WriteEntryAsync(new PaxTarEntry(TarEntryType.RegularFile, name) { DataStream = data }, cancellationToken);
    }

    private static async Task CopyOutputAsync(Process process, FileStream file)
    {
        try
        {
            await process.StandardOutput.BaseStream.CopyToAsync(file, CancellationToken.None);
        }
        catch
        {
            // Nobody reads the output any more: without this age would wait forever, and so would the writer of the records.
            Kill(process);
            throw;
        }
    }

    /// <summary>A write to age that has already stopped fails a little earlier than the system reports the exit.</summary>
    private static async Task<bool> HasExitedAsync(Process process)
    {
        try
        {
            await process.WaitForExitAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(1));
            return true;
        }
        catch (TimeoutException)
        {
            return false;
        }
    }

    private static void Kill(Process process)
    {
        try
        {
            // With the children: a launcher in the place of age would leave one that holds the pipes, and the export would hang.
            process.Kill(entireProcessTree: true);
        }
        catch (Exception exception) when (exception is InvalidOperationException or Win32Exception or AggregateException)
        {
            // It has already exited or is exiting.
        }
    }

    private static FileStream CreateFile(string path)
    {
        var options = new FileStreamOptions
        {
            Mode = FileMode.CreateNew,
            Access = FileAccess.Write,
            Options = FileOptions.Asynchronous,
        };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        return new FileStream(path, options);
    }
}
