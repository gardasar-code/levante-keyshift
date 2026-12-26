using System.Text;
using Levante.Keyshift.Samples.CustomAdapter;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>Handling of the key material and the rotation of the key file.</summary>
public sealed class LocalKeyFileTests
{
    [Fact]
    public async Task Should_Zero_Keys_When_Content_Is_Disposed()
    {
        var file = Encoding.ASCII.GetBytes($"key:1:{new string('a', 64)}\n");
        var buffer = new byte[file.Length];

        using (var content = await LocalKeyFile.ReadAsync(new MemoryStream(file), buffer, TestContext.Current.CancellationToken))
        {
            Assert.Equal(1, content.GetLatestVersion("key"));
        }

        Assert.All(buffer, static x => Assert.Equal(0, x));
    }

    [Fact]
    public async Task Should_Zero_Keys_When_Read_Fails_Halfway()
    {
        var buffer = new byte[64];

        await Assert.ThrowsAsync<EndOfStreamException>(() => LocalKeyFile.ReadAsync(
            new MemoryStream([1, 2, 3]), buffer, TestContext.Current.CancellationToken));

        Assert.All(buffer, static x => Assert.Equal(0, x));
    }

    /// <summary>The same through the adapter, for a wrap that succeeds and for a rewrap that fails.</summary>
    [Fact]
    public async Task Should_Zero_Keys_When_Adapter_Finishes_Call()
    {
        var ct = TestContext.Current.CancellationToken;
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, ct);
        var file = await File.ReadAllBytesAsync(stand.KeysFile, ct);
        List<byte[]> buffers = [];
        var provider = CreateProvider(stand, (_, token) =>
        {
            buffers.Add(new byte[file.Length]);
            return LocalKeyFile.ReadAsync(new MemoryStream(file), buffers[^1], token);
        });

        await provider.RewrapAsync(wrapped, KeyFileStand.Context, ct);
        wrapped[^1] ^= 1;
        await Assert.ThrowsAsync<KeyProviderException>(() => provider.RewrapAsync(wrapped, KeyFileStand.Context, ct));

        Assert.Equal(2, buffers.Count);
        Assert.All(buffers.SelectMany(static x => x), static x => Assert.Equal(0, x));
    }

    /// <summary>The contract cancels only before a call.</summary>
    [Fact]
    public async Task Should_Stop_And_Zero_Keys_When_Canceled_In_Middle_Of_Read()
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        using var source = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        var stream = new StuckStream();
        var buffer = new byte[64];
        var provider = CreateProvider(stand, (_, token) => LocalKeyFile.ReadAsync(stream, buffer, token));

        var call = provider.RewrapAsync(wrapped, KeyFileStand.Context, source.Token);
        await stream.Stuck.WaitAsync(TestContext.Current.CancellationToken);
        Assert.Contains((byte)1, buffer);
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => call.WaitAsync(TimeSpan.FromSeconds(30), TestContext.Current.CancellationToken));
        Assert.All(buffer, static x => Assert.Equal(0, x));
    }

    [Fact]
    public void Should_Keep_Old_Versions_And_Other_Keys_When_Key_Is_Rotated()
    {
        using var stand = new KeyFileStand();
        stand.Rotate("other-key");
        var before = File.ReadAllLines(stand.KeysFile);

        stand.Rotate();

        var after = File.ReadAllLines(stand.KeysFile);
        Assert.Equal(before, after[..^1]);
        Assert.StartsWith($"{KeyFileStand.Key}:2:", after[^1], StringComparison.Ordinal);
        Assert.Equal(after.Length, after.Select(static x => x.Split(':')[2]).Distinct().Count());
        Assert.Equal([stand.KeysFile], Directory.GetFiles(Path.GetDirectoryName(stand.KeysFile)!));
    }

    [Fact]
    public void Should_Leave_File_Alone_When_Another_Rotation_Is_Running()
    {
        using var stand = new KeyFileStand();
        var before = File.ReadAllText(stand.KeysFile);
        File.WriteAllText(stand.KeysFile + ".new", "");

        Assert.Throws<IOException>(() => stand.Rotate());

        Assert.Equal(before, File.ReadAllText(stand.KeysFile));
        Assert.True(File.Exists(stand.KeysFile + ".new"));
    }

    [Fact]
    public void Should_Leave_File_Alone_When_It_Is_Damaged()
    {
        using var stand = new KeyFileStand();
        File.WriteAllText(stand.KeysFile, "damaged");

        Assert.Throws<InvalidDataException>(() => stand.Rotate());

        Assert.Equal("damaged", File.ReadAllText(stand.KeysFile));
        Assert.False(File.Exists(stand.KeysFile + ".new"));
    }

    /// <summary>A line of <c>profile-key</c> takes 79 bytes. The first file has room for one more, the second lacks a byte, the
    /// third has used up the version numbers.</summary>
    [Theory]
    [InlineData(LocalKeyFile.MaxSize - 79, 1, true)]
    [InlineData(LocalKeyFile.MaxSize - 78, 1, false)]
    [InlineData(0, int.MaxValue, false)]
    public async Task Should_Leave_File_Alone_When_There_Is_No_Room(int size, int version, bool hasRoom)
    {
        using var stand = new KeyFileStand();
        var before = CreateFile(size, version);
        File.WriteAllText(stand.KeysFile, before);

        if (hasRoom)
        {
            stand.Rotate();
        }
        else
        {
            Assert.Throws<InvalidDataException>(() => stand.Rotate());
            Assert.Equal(before, File.ReadAllText(stand.KeysFile));
        }

        Assert.False(File.Exists(stand.KeysFile + ".new"));
        Assert.NotEmpty(await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken));
    }

    [Fact]
    public void Should_Refuse_When_File_Is_Symbolic_Link()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows needs a privilege to create a symbolic link.");
        using var stand = new KeyFileStand();
        var before = File.ReadAllText(stand.KeysFile);
        var link = stand.KeysFile + ".link";
        File.CreateSymbolicLink(link, stand.KeysFile);

        Assert.Throws<IOException>(() => LocalKeyFile.AddKeyVersion(link, KeyFileStand.Key));

        Assert.NotNull(new FileInfo(link).LinkTarget);
        Assert.Equal(before, File.ReadAllText(stand.KeysFile));
    }

    [Fact]
    public void Should_Reject_Key_Name_When_It_Would_Break_File()
    {
        using var stand = new KeyFileStand();

        Assert.Throws<ArgumentException>(() => stand.Rotate("a:1\nb"));
    }

    [Fact]
    public void Should_Be_Readable_Only_By_Owner_When_File_Is_Created()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows has no Unix file permissions.");
        using var stand = new KeyFileStand();
        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(stand.KeysFile));
        }
    }

    /// <summary>A service that reads the file through its group must not lose access after a rotation.</summary>
    [Fact]
    public void Should_Keep_Permissions_When_Key_Is_Rotated()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows has no Unix file permissions.");
        using var stand = new KeyFileStand();
        if (!OperatingSystem.IsWindows())
        {
            // Write access of the group is what a usual umask removes from a new file.
            const UnixFileMode mode =
                UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.GroupWrite;
            File.SetUnixFileMode(stand.KeysFile, mode);

            stand.Rotate();

            Assert.Equal(mode, File.GetUnixFileMode(stand.KeysFile));
        }
    }

    private static LocalFileKeyWrappingProvider CreateProvider(
        KeyFileStand stand, Func<string, CancellationToken, Task<LocalKeyFileContent>> readKeys)
    {
        var options = new LocalFileKmsOptions();
        stand.Configure(options);
        return new LocalFileKeyWrappingProvider(KeyFileStand.ProviderId, options, readKeys);
    }

    /// <summary>A valid file of the given size: the key of the stand and filler lines.</summary>
    private static string CreateFile(int size, int version)
    {
        var digits = new string('0', 64);
        var text = new StringBuilder($"{KeyFileStand.Key}:{version}:{digits}\n");
        while (text.Length < size)
        {
            // A line has at least 68 characters. The name takes up what is left at the end.
            var left = size - text.Length;
            var line = left < 2 * 100 ? left : 100;
            text.Append('f', line - 68).Append(":1:").Append(digits).Append('\n');
        }

        return text.ToString();
    }

    /// <summary>Gives a few bytes and then waits until canceled.</summary>
    private sealed class StuckStream : MemoryStream
    {
        private readonly TaskCompletionSource _stuck = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private bool _isStarted;

        public Task Stuck => _stuck.Task;

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_isStarted)
            {
                _isStarted = true;
                buffer.Span[..3].Fill(1);
                return 3;
            }

            _stuck.SetResult();
            await Task.Delay(Timeout.Infinite, cancellationToken);
            return 0;
        }
    }
}
