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
}
