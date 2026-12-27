using System.Diagnostics;
using System.Security.Cryptography;
using Levante.Keyshift.Samples.PartnerExport;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>The export is opened by the original age, and after any failure nothing looks like a finished one.</summary>
public sealed class PartnerExportTests
{
    private static readonly Guid ExportId = Guid.NewGuid();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Give_Partner_Same_Bytes_When_Export_Is_Complete()
    {
        using var stand = new AgeStand();
        byte[][] contents = [[], [1], RandomNumberGenerator.GetBytes(64 * 1024), RandomNumberGenerator.GetBytes(3_000_000)];
        List<ExportRecord> records = [];
        for (var i = 0; i < contents.Length; i++)
        {
            records.Add(await stand.CreateRecordAsync($"record-{i}", contents[i]));
        }

        var count = await stand.CreateExporter().ExportAsync(
            records.ToAsyncEnumerable(), stand.CreateRecipient(), ExportId, stand.Destination, Ct);

        var (exitCode, archive) = stand.Decrypt(stand.Destination);
        Assert.Equal(0, exitCode);
        var (received, manifest) = AgeStand.ReadArchive(archive);
        Assert.Equal(new ExportManifest(ExportId, contents.Length), manifest);
        Assert.Equal(contents.Length, count);
        Assert.Equal(records.Select(static x => $"records/{x.Name}"), received.Select(static x => x.Key));
        Assert.Equal(contents, received.Select(static x => x.Value));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(stand.Destination)!));
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(stand.Destination));
        }
    }

    /// <summary>300 MiB of records in a process that may take 64 MiB for managed objects.</summary>
    [Fact]
    public async Task Should_Export_When_Data_Is_Larger_Than_Memory()
    {
        using var stand = new AgeStand();
        var key = stand.GetPublicKey();
        var keyFile = stand.GetPath("public.txt");
        await File.WriteAllTextAsync(keyFile, key, Ct);
        var start = new ProcessStartInfo(
            "dotnet",
            [
                typeof(PartnerExporter).Assembly.Location,
                stand.AgePath,
                AgeStand.GetHash(stand.AgePath),
                keyFile,
                PartnerRecipient.GetFingerprint(key),
                stand.Destination,
                "300",
                "1048576",
            ])
        {
            RedirectStandardError = true,
        };
        start.Environment["DOTNET_GCHeapHardLimit"] = "0x4000000";

        using var process = Process.Start(start)!;
        var errors = await process.StandardError.ReadToEndAsync(Ct);
        await process.WaitForExitAsync(Ct);

        Assert.True(process.ExitCode == 0, errors);
        var (exitCode, archive) = stand.Decrypt(stand.Destination);
        Assert.Equal(0, exitCode);
        var (received, manifest) = AgeStand.ReadArchive(archive);
        Assert.Equal(300, manifest.Records);
        Assert.Equal(300, received.Count);
        Assert.All(received, static x => Assert.Equal(1048576, x.Value.Length));
    }

    [Fact]
    public async Task Should_Leave_Nothing_When_Record_Is_Corrupted()
    {
        using var stand = new AgeStand();
        var broken = await stand.CreateRecordAsync("broken", new byte[100]);
        var envelope = broken.Envelope.ToArray();
        envelope[^1] ^= 1;

        await Assert.ThrowsAnyAsync<KeyshiftException>(
            () => ExportAsync(stand, ReadAsync(stand, broken with { Envelope = envelope })));

        stand.AssertNothingIsLeft();
    }

    [Fact]
    public async Task Should_Leave_Nothing_When_Storage_Fails()
    {
        using var stand = new AgeStand();

        var error = await Assert.ThrowsAsync<IOException>(() => ExportAsync(stand, FailAsync(stand)));

        Assert.Equal("storage", error.Message);
        stand.AssertNothingIsLeft();
    }

    [Theory]
    [InlineData("../record")]
    [InlineData("a/b")]
    [InlineData("a.txt")]
    [InlineData("")]
    public async Task Should_Leave_Nothing_When_Name_Could_Leave_Folder(string name)
    {
        using var stand = new AgeStand();
        var record = await stand.CreateRecordAsync("record", [1]);

        await Assert.ThrowsAsync<ArgumentException>(() => ExportAsync(stand, ReadAsync(stand, record with { Name = name })));

        stand.AssertNothingIsLeft();
    }

    /// <summary>The records never end, so only the cancellation can stop the export. The second case waits inside the storage.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Leave_Nothing_When_Export_Is_Canceled(bool isWaiting)
    {
        using var stand = new AgeStand();
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        var record = await stand.CreateRecordAsync("record", new byte[1_000_000]);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stand.CreateExporter().ExportAsync(
            RepeatAsync(), stand.CreateRecipient(), ExportId, stand.Destination, cancellation.Token));

        stand.AssertNothingIsLeft();

        async IAsyncEnumerable<ExportRecord> RepeatAsync()
        {
            for (var i = 0; ; i++)
            {
                if (i == 5)
                {
                    cancellation.CancelAfter(TimeSpan.FromMilliseconds(50));
                    if (isWaiting)
                    {
                        await Task.Delay(Timeout.Infinite, cancellation.Token);
                    }
                }

                yield return record with { Name = $"record-{i}" };
            }
        }
    }

    /// <summary>The key has the right type and the confirmed fingerprint, but its checksum is wrong: only age notices it. A small export fits into the pipe,
    /// so only the exit code shows the failure.</summary>
    [Theory]
    [InlineData(1)]
    [InlineData(3_000_000)]
    public async Task Should_Report_Age_Error_When_It_Refuses_Key(int size)
    {
        using var stand = new AgeStand();
        var key = stand.GetPublicKey();
        var broken = key[..^1] + (key[^1] == 'q' ? 'p' : 'q');
        var record = await stand.CreateRecordAsync("record", new byte[size]);

        var error = await Assert.ThrowsAsync<AgeException>(() => stand.CreateExporter().ExportAsync(
            new[] { record }.ToAsyncEnumerable(), stand.CreateRecipient(broken), ExportId, stand.Destination, Ct));

        Assert.Contains("code 1", error.Message, StringComparison.Ordinal);
        stand.AssertNothingIsLeft();
    }

    /// <summary>The partner may collect files automatically, and the application may be killed at any moment.</summary>
    [Fact]
    public async Task Should_Not_Use_Final_Name_When_Export_Is_Not_Complete()
    {
        using var stand = new AgeStand();
        var folder = Path.GetDirectoryName(stand.Destination)!;
        string[] files = [];

        await ExportAsync(stand, ReadAndLookAsync());

        Assert.EndsWith(".part", Assert.Single(files), StringComparison.Ordinal);
        Assert.Equal([stand.Destination], Directory.GetFiles(folder));

        async IAsyncEnumerable<ExportRecord> ReadAndLookAsync()
        {
            yield return await stand.CreateRecordAsync("first", new byte[1_000_000]);
            files = Directory.GetFiles(folder);
        }
    }

    [Fact]
    public async Task Should_Keep_File_When_It_Appears_During_Export()
    {
        using var stand = new AgeStand();

        await Assert.ThrowsAsync<IOException>(() => ExportAsync(stand, ReadAndWriteAsync()));

        Assert.Equal("other", await File.ReadAllTextAsync(stand.Destination, Ct));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(stand.Destination)!));

        async IAsyncEnumerable<ExportRecord> ReadAndWriteAsync()
        {
            yield return await stand.CreateRecordAsync("first", [1]);
            await File.WriteAllTextAsync(stand.Destination, "other", Ct);
        }
    }

    [Fact]
    public async Task Should_Leave_Nothing_When_Two_Names_Differ_Only_In_Case()
    {
        using var stand = new AgeStand();
        var record = await stand.CreateRecordAsync("record", [1]);

        await Assert.ThrowsAsync<ArgumentException>(
            () => ExportAsync(stand, ReadAsync(stand, record, record with { Name = "RECORD" })));

        stand.AssertNothingIsLeft();
    }

    /// <summary>For age the end of its input means a complete export, so it must be stopped before that.</summary>
    [Fact]
    public async Task Should_Stop_Age_Before_Its_Input_Ends_When_Storage_Fails()
    {
        using var stand = new AgeStand();
        var exporter = stand.CreateExporter("cat > /dev/null\n: > \"$0.ended\"");
        var recipient = stand.CreateRecipient();

        await exporter.ExportAsync(ReadAsync(stand), recipient, ExportId, stand.Destination, Ct);
        Assert.True(File.Exists(stand.GetPath("script.ended")));
        File.Delete(stand.GetPath("script.ended"));
        File.Delete(stand.Destination);
        await Assert.ThrowsAsync<IOException>(
            () => exporter.ExportAsync(FailAsync(stand), recipient, ExportId, stand.Destination, Ct));
        await Task.Delay(TimeSpan.FromMilliseconds(300), Ct);

        Assert.False(File.Exists(stand.GetPath("script.ended")));
        stand.AssertNothingIsLeft();
    }

    /// <summary>
    /// The program does not read its input: the pipe is full, and the write itself waits. Its child holds the pipes, so both must be
    /// stopped.
    /// </summary>
    [Fact]
    public async Task Should_Leave_Nothing_When_Canceled_While_Age_Is_Stuck()
    {
        using var stand = new AgeStand();
        using var cancellation = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stand.CreateExporter("sleep 60\n:").ExportAsync(
                ReadAndCancelAsync(), stand.CreateRecipient(), ExportId, stand.Destination, cancellation.Token)
            .WaitAsync(TimeSpan.FromSeconds(20), Ct));

        stand.AssertNothingIsLeft();

        async IAsyncEnumerable<ExportRecord> ReadAndCancelAsync()
        {
            var record = await stand.CreateRecordAsync("first", new byte[3_000_000]);
            cancellation.CancelAfter(TimeSpan.FromMilliseconds(500));
            yield return record;
        }
    }

    [Fact]
    public async Task Should_Require_Post_Quantum_Encryption_When_Age_Is_Started()
    {
        using var stand = new AgeStand();

        var error = await Assert.ThrowsAsync<AgeException>(() => stand
            .CreateExporter("cat > /dev/null\necho \"required=$AGE_PQC_REQUIRED\" >&2\nexit 3")
            .ExportAsync(ReadAsync(stand), stand.CreateRecipient(), ExportId, stand.Destination, Ct));

        Assert.Contains("code 3: required=ALLOW_ONLY_DECRYPT", error.Message, StringComparison.Ordinal);
        stand.AssertNothingIsLeft();
    }

    [Fact]
    public async Task Should_Keep_File_When_It_Already_Exists()
    {
        using var stand = new AgeStand();
        await File.WriteAllTextAsync(stand.Destination, "previous", Ct);

        await Assert.ThrowsAsync<IOException>(() => ExportAsync(stand, ReadAsync(stand)));

        Assert.Equal("previous", await File.ReadAllTextAsync(stand.Destination, Ct));
        Assert.Single(Directory.GetFiles(Path.GetDirectoryName(stand.Destination)!));
    }

    [Fact]
    public void Should_Refuse_Key_When_It_Is_Not_Post_Quantum_Or_Not_Confirmed()
    {
        using var stand = new AgeStand();
        var classical = stand.GetPublicKey(stand.CreateKey("classical", isPostQuantum: false));
        var key = stand.GetPublicKey();
        var other = stand.GetPublicKey(stand.CreateKey("other"));

        Assert.Throws<ArgumentException>(() => stand.CreateRecipient(classical));
        Assert.Throws<ArgumentException>(() => stand.CreateRecipient($"{key}\n{other}"));
        Assert.Throws<ArgumentException>(() => stand.CreateRecipient("age1yubikey1qqqq"));
        Assert.Throws<ArgumentException>(() => PartnerRecipient.Create(other, PartnerRecipient.GetFingerprint(key)));
        Assert.Equal(key, PartnerRecipient.Create(key + "\r\n", PartnerRecipient.GetFingerprint(key).ToUpperInvariant()).Value);
    }

    [Fact]
    public void Should_Refuse_Program_When_It_Is_Missing_Or_Replaced()
    {
        using var stand = new AgeStand();
        var hash = AgeStand.GetHash(stand.AgePath);

        Assert.Throws<AgeException>(() => AgeProgram.Open(stand.GetPath("missing"), hash));
        Assert.Throws<AgeException>(() => AgeProgram.Open("age", hash));
        File.AppendAllText(stand.AgePath, "x");
        Assert.Throws<AgeException>(() => AgeProgram.Open(stand.AgePath, hash));
    }

    /// <summary>
    /// What the guide tells the partner: only the exit code shows that the file is whole. When the end is missing, age has already
    /// written the verified beginning.
    /// </summary>
    [Fact]
    public async Task Should_Be_Refused_By_Partner_When_File_Is_Damaged_Or_Foreign()
    {
        const int chunk = 64 * 1024;
        using var stand = new AgeStand();
        await ExportAsync(stand, ReadAsync(stand, await stand.CreateRecordAsync("record", new byte[5 * chunk])));
        var file = await File.ReadAllBytesAsync(stand.Destination, Ct);
        var archive = stand.Decrypt(stand.Destination).Archive;
        var chunks = (archive.Length + chunk - 1) / chunk;
        var header = file.Length - archive.Length - (chunks * 16);
        var changed = file.ToArray();
        changed[file.Length / 2] ^= 1;

        Assert.Equal(0, Decrypt(file).ExitCode);
        Assert.Equal(1, Decrypt(changed).ExitCode);
        Assert.Equal(1, Decrypt([.. file, 0]).ExitCode);
        Assert.Equal((1, 2 * chunk), Decrypt(file[..(header + (2 * (chunk + 16)) + 1000)]));
        Assert.Equal((1, 2 * chunk), Decrypt(file[..(header + (2 * (chunk + 16)))]));
        Assert.Equal((1, 0), Decrypt(file, stand.CreateKey("foreign")));

        (int ExitCode, int Length) Decrypt(byte[] content, string? keyFile = null)
        {
            var path = stand.GetPath("received.age");
            File.WriteAllBytes(path, content);
            var (exitCode, result) = stand.Decrypt(path, keyFile);
            return (exitCode, result.Length);
        }
    }

    /// <summary>A file made by age 1.4.0 on 27 December 2026. A new version of age must open it.</summary>
    [Fact]
    public void Should_Open_Stored_Export_When_Age_Is_Updated()
    {
        using var stand = new AgeStand();
        var folder = Path.Combine(AppContext.BaseDirectory, "Age");

        var (exitCode, archive) = stand.Decrypt(Path.Combine(folder, "export-1.4.0.age"), Path.Combine(folder, "test-key.txt"));

        Assert.Equal(0, exitCode);
        var (records, manifest) = AgeStand.ReadArchive(archive);
        Assert.Equal(3, manifest.Records);
        Assert.Equal(["records/profile-1", "records/profile-2", "records/profile-3"], records.Select(static x => x.Key));
    }

    private static Task<long> ExportAsync(AgeStand stand, IAsyncEnumerable<ExportRecord> records) =>
        stand.CreateExporter().ExportAsync(records, stand.CreateRecipient(), ExportId, stand.Destination, Ct);

    /// <summary>A valid record before the tested one: age has already started to write.</summary>
    private static async IAsyncEnumerable<ExportRecord> ReadAsync(AgeStand stand, params ExportRecord[] records)
    {
        yield return await stand.CreateRecordAsync("first", new byte[1_000_000]);
        foreach (var record in records)
        {
            yield return record;
        }
    }

    private static async IAsyncEnumerable<ExportRecord> FailAsync(AgeStand stand)
    {
        yield return await stand.CreateRecordAsync("first", new byte[1_000_000]);
        throw new IOException("storage");
    }
}
