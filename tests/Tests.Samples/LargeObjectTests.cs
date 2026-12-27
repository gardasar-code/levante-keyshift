using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using Levante.Keyshift.Samples.LargeObjects;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>An object in parts is read whole or refused. The parts are small here: 16 bytes, 128 parts in a batch.</summary>
public sealed class LargeObjectTests : IDisposable
{
    private const int PartSize = 16;
    private static readonly Guid Tenant = Guid.NewGuid();
    private static readonly Guid Document = Guid.NewGuid();

    private readonly DirectoryInfo _folder = Directory.CreateTempSubdirectory("keyshift-large-objects-");
    private readonly InMemoryKeyWrappingProvider _kms = new InMemoryKeyWrappingProvider("demo").AddKey("document-key");
    private readonly ServiceProvider _services;
    private readonly FileStorage _storage;
    private readonly LargeObjectStore _store;

    public LargeObjectTests()
    {
        _services = new ServiceCollection()
            .AddSingleton<IKeyWrappingProvider>(_kms)
            .AddKeyshift(static x =>
            {
                foreach (var purpose in (string[])[LargeObjectStore.ManifestPurpose, LargeObjectStore.PartPurpose])
                {
                    x.Policies.Add(new PolicyOptions
                    {
                        Purpose = purpose,
                        Write = new RouteOptions { ProviderId = "demo", KeyId = "document-key" },
                    });
                }
            })
            .BuildServiceProvider();
        _storage = new FileStorage(_folder.FullName);
        _store = new LargeObjectStore(_services.GetRequiredService<IEnvelopeEncryptor>(), _storage, PartSize);
    }

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _services.Dispose();
        _folder.Delete(recursive: true);
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(16, 1)]
    [InlineData(17, 2)]
    [InlineData(16 * 128, 128)]
    [InlineData((16 * 128) + 1, 129)]
    [InlineData(5000, 313)]
    public async Task Should_Return_Same_Bytes_When_Object_Is_Complete(int length, int parts)
    {
        var data = RandomNumberGenerator.GetBytes(length);

        var manifest = await WriteAsync(data);

        Assert.Equal(parts, manifest.PartCount);
        Assert.Equal(parts, _folder.GetFiles("*", SearchOption.AllDirectories).Length - 1);
        Assert.Equal(data, await ReadAsync());
    }

    [Theory]
    [InlineData(0, 1)]
    [InlineData(15, 2)]
    [InlineData(16, 16)]
    [InlineData(40, 3000)]
    [InlineData(4999, 1)]
    [InlineData(4990, 1000)]
    [InlineData(5000, 1)]
    [InlineData(100, 0)]
    public async Task Should_Return_Only_Range_When_It_Is_Requested(int offset, int count)
    {
        var data = RandomNumberGenerator.GetBytes(5000);
        await WriteAsync(data);

        Assert.Equal(data.Skip(offset).Take(count), await ReadAsync(offset, count));
    }

    [Fact]
    public async Task Should_Read_Only_Its_Parts_When_Range_Is_Requested()
    {
        var data = RandomNumberGenerator.GetBytes(100);
        var manifest = await WriteAsync(data);
        File.Delete(GetPartPath(manifest, 0));
        File.Delete(GetPartPath(manifest, 3));

        Assert.Equal(data[16..48], await ReadAsync(16, 32));
    }

    [Theory]
    [InlineData(-1, 1)]
    [InlineData(101, 1)]
    [InlineData(0, -1)]
    public async Task Should_Reject_Range_When_It_Is_Outside_Object(int offset, int count)
    {
        await WriteAsync(new byte[100]);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => ReadAsync(offset, count));
    }

    [Theory]
    [InlineData(0)]
    [InlineData(3)]
    [InlineData(6)]
    public async Task Should_Refuse_When_Part_Is_Missing(int index)
    {
        var manifest = await WriteAsync(new byte[100]);
        File.Delete(GetPartPath(manifest, index));

        await Assert.ThrowsAsync<InvalidDataException>(() => ReadAsync());
    }

    [Fact]
    public async Task Should_Refuse_When_Parts_Are_Swapped()
    {
        var manifest = await WriteAsync(RandomNumberGenerator.GetBytes(100));
        var (first, second) = (GetPartPath(manifest, 1), GetPartPath(manifest, 2));
        var content = await File.ReadAllBytesAsync(first, Ct);
        File.Copy(second, first, overwrite: true);
        await File.WriteAllBytesAsync(second, content, Ct);

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync());
    }

    [Fact]
    public async Task Should_Refuse_When_Part_Is_Repeated()
    {
        var manifest = await WriteAsync(RandomNumberGenerator.GetBytes(100));
        File.Copy(GetPartPath(manifest, 1), GetPartPath(manifest, 2), overwrite: true);

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync());
    }

    [Fact]
    public async Task Should_Refuse_When_Part_Is_From_Old_Version()
    {
        var old = await WriteAsync(RandomNumberGenerator.GetBytes(100));
        var current = await WriteAsync(RandomNumberGenerator.GetBytes(100));
        File.Copy(GetPartPath(old, 1), GetPartPath(current, 1), overwrite: true);

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync());
    }

    [Fact]
    public async Task Should_Refuse_When_Part_Takes_Place_Of_Manifest()
    {
        var content = new ObjectManifest(Guid.NewGuid(), 0, PartSize).ToBytes();
        var small = new LargeObjectStore(_services.GetRequiredService<IEnvelopeEncryptor>(), _storage, content.Length);
        var manifest = await small.WriteAsync(Tenant, Document, new MemoryStream(content), Ct);
        File.Copy(GetPartPath(manifest, 0), _storage.GetManifestPath(Tenant, Document), overwrite: true);

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Refuse_When_Manifest_Is_From_Another_Place(bool sameTenant)
    {
        await WriteAsync(new byte[100]);
        var (tenant, document) = sameTenant ? (Tenant, Guid.NewGuid()) : (Guid.NewGuid(), Document);
        await _store.WriteAsync(tenant, document, new MemoryStream(new byte[100]), Ct);
        File.Copy(_storage.GetManifestPath(tenant, document), _storage.GetManifestPath(Tenant, Document), overwrite: true);

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => ReadAsync());
    }

    [Fact]
    public async Task Should_Refuse_When_Part_Has_Wrong_Length()
    {
        var manifest = await WriteAsync(new byte[100]);
        var context = LargeObjectStore.CreatePartContext(Tenant, Document, manifest.Version, 1);
        var envelope = await _services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(new byte[15], context, Ct);
        await File.WriteAllBytesAsync(GetPartPath(manifest, 1), envelope, Ct);

        await Assert.ThrowsAsync<InvalidDataException>(() => ReadAsync());
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Refuse_Without_Reading_When_File_Is_Too_Large(bool isManifest)
    {
        var manifest = await WriteAsync(new byte[100]);
        var path = isManifest ? _storage.GetManifestPath(Tenant, Document) : GetPartPath(manifest, 1);
        await using (var file = File.OpenWrite(path))
        {
            file.SetLength(100_000);
        }

        await Assert.ThrowsAsync<InvalidDataException>(() => ReadAsync());
    }

    [Theory]
    [InlineData("{}")]
    [InlineData("null")]
    [InlineData("[1]")]
    [InlineData("""{"version":"00000000-0000-0000-0000-000000000000","length":1,"partSize":1}""")]
    [InlineData("""{"version":"11111111-1111-1111-1111-111111111111","partSize":1}""")]
    [InlineData("""{"version":"11111111-1111-1111-1111-111111111111","length":-1,"partSize":1}""")]
    [InlineData("""{"version":"11111111-1111-1111-1111-111111111111","length":1,"partSize":0}""")]
    [InlineData("""{"version":"11111111-1111-1111-1111-111111111111","length":1,"partSize":16777217}""")]
    public void Should_Refuse_When_Manifest_Has_Invalid_Content(string json) =>
        Assert.Throws<InvalidDataException>(() => ObjectManifest.Parse(Encoding.UTF8.GetBytes(json)));

    /// <summary>The known limit: an old manifest with its old parts is as valid as an old record.</summary>
    [Fact]
    public async Task Should_Accept_Old_Version_When_Its_Manifest_Is_Restored()
    {
        byte[] old = [1, 2, 3];
        await WriteAsync(old);
        var envelope = await File.ReadAllBytesAsync(_storage.GetManifestPath(Tenant, Document), Ct);
        await WriteAsync([4, 5, 6]);
        await File.WriteAllBytesAsync(_storage.GetManifestPath(Tenant, Document), envelope, Ct);

        Assert.Equal(old, await ReadAsync());
    }

    [Fact]
    public async Task Should_Keep_Previous_Version_When_Write_Fails()
    {
        var data = RandomNumberGenerator.GetBytes(100);
        await WriteAsync(data);

        await Assert.ThrowsAsync<IOException>(() => _store.WriteAsync(Tenant, Document, new BrokenStream(), Ct));

        Assert.Equal(2, _storage.GetVersions(Tenant, Document).Count);
        Assert.Equal(data, await ReadAsync());
    }

    [Fact]
    public async Task Should_Delete_Only_Old_Unused_Versions_When_Cleaning()
    {
        var old = await WriteAsync(new byte[100]);
        var data = RandomNumberGenerator.GetBytes(100);
        await WriteAsync(data);
        await Assert.ThrowsAsync<IOException>(() => _store.WriteAsync(Tenant, Document, new BrokenStream(), Ct));
        var past = DateTime.UtcNow.AddYears(-1);

        // Written a year ago but replaced only now: somebody may be reading it.
        Directory.SetLastWriteTimeUtc(Path.GetDirectoryName(GetPartPath(old, 0))!, past);
        Assert.Equal(0, await _store.CleanAsync(Tenant, Document, TimeSpan.FromHours(1), Ct));

        // The unfinished version is still young.
        File.SetLastWriteTimeUtc(_storage.GetManifestPath(Tenant, Document), past);
        Assert.Equal(1, await _store.CleanAsync(Tenant, Document, TimeSpan.FromHours(1), Ct));
        Assert.DoesNotContain(_storage.GetVersions(Tenant, Document), x => x.Version == old.Version);
        Assert.Equal(data, await ReadAsync());
    }

    [Theory]
    [InlineData(-1)]
    [InlineData(0)]
    [InlineData(EnvelopeFormat.MaxPlaintextSize + 1)]
    public void Should_Refuse_Part_Size_When_It_Cannot_Be_Read_Back(int partSize) => Assert.Throws<ArgumentOutOfRangeException>(
        () => new LargeObjectStore(_services.GetRequiredService<IEnvelopeEncryptor>(), _storage, partSize));

    [Fact]
    public async Task Should_Read_Object_When_It_Was_Written_With_Another_Part_Size()
    {
        var data = RandomNumberGenerator.GetBytes(1000);
        var other = new LargeObjectStore(_services.GetRequiredService<IEnvelopeEncryptor>(), _storage, 7);
        await other.WriteAsync(Tenant, Document, new MemoryStream(data), Ct);

        Assert.Equal(data, await ReadAsync());
    }

    /// <summary>Only somebody with the right to encrypt can make such a manifest. The read must still end.</summary>
    [Fact(Timeout = 10_000)]
    public async Task Should_Refuse_When_Length_Is_Largest_Possible()
    {
        var manifest = new ObjectManifest(Guid.NewGuid(), long.MaxValue, 1);
        var envelope = await _services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(
            manifest.ToBytes(), LargeObjectStore.CreateManifestContext(Tenant, Document), TestContext.Current.CancellationToken);
        await _storage.WriteManifestAsync(Tenant, Document, envelope, Ct);

        await Assert.ThrowsAsync<InvalidDataException>(() => ReadAsync(long.MaxValue - 1));
    }

    [Fact]
    public async Task Should_Keep_Previous_File_When_Its_Replacement_Fails()
    {
        byte[] data = [1, 2, 3];
        await WriteAsync(data);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => _storage.WriteManifestAsync(Tenant, Document, new byte[100], new CancellationToken(canceled: true)));

        Assert.Equal(data, await ReadAsync());
        Assert.Equal(2, _folder.GetFiles("*", SearchOption.AllDirectories).Length);
    }

    [Fact]
    public async Task Should_Delete_Nothing_When_Cleaning_Without_Manifest()
    {
        await WriteAsync(new byte[100]);
        File.Delete(_storage.GetManifestPath(Tenant, Document));

        await Assert.ThrowsAsync<FileNotFoundException>(() => _store.CleanAsync(Tenant, Document, TimeSpan.FromHours(-1), Ct));

        Assert.Single(_storage.GetVersions(Tenant, Document));
    }

    [Fact]
    public async Task Should_Not_Find_Object_When_It_Is_Deleted()
    {
        await WriteAsync(new byte[100]);

        _store.Delete(Tenant, Document);
        _store.Delete(Tenant, Document);

        await Assert.ThrowsAsync<FileNotFoundException>(() => ReadAsync());
        Assert.Empty(_storage.GetVersions(Tenant, Document));
    }

    /// <summary>The guide says that parts and the manifest are migrated in place, like any other record.</summary>
    [Fact]
    public async Task Should_Read_Object_When_Its_Records_Are_Migrated_To_New_Key_Version()
    {
        var data = RandomNumberGenerator.GetBytes(100);
        var manifest = await WriteAsync(data);
        _kms.RotateKey("document-key");
        var migrator = _services.GetRequiredService<IEnvelopeMigrator>();

        await MigrateAsync(_storage.GetManifestPath(Tenant, Document), LargeObjectStore.CreateManifestContext(Tenant, Document));
        for (var i = 0; i < manifest.PartCount; i++)
        {
            await MigrateAsync(
                GetPartPath(manifest, i), LargeObjectStore.CreatePartContext(Tenant, Document, manifest.Version, i));
        }

        Assert.Equal(data, await ReadAsync());

        async Task MigrateAsync(string path, EncryptionContext context)
        {
            var result = await migrator.MigrateAsync(await File.ReadAllBytesAsync(path, Ct), context, cancellationToken: Ct);
            Assert.NotEqual(MigrationAction.Unchanged, result.Action);
            await File.WriteAllBytesAsync(path, result.Envelope, Ct);
        }
    }

    /// <summary>200 MiB in a process that may take 64 MiB for managed objects.</summary>
    [Fact]
    public async Task Should_Store_Object_When_It_Is_Larger_Than_Memory()
    {
        var start = new ProcessStartInfo("dotnet", [typeof(LargeObjectStore).Assembly.Location, "200"])
        {
            RedirectStandardOutput = true,
        };
        start.Environment["DOTNET_GCHeapHardLimit"] = "0x4000000";

        using var process = Process.Start(start)!;
        var output = await process.StandardOutput.ReadToEndAsync(Ct);
        await process.WaitForExitAsync(Ct);

        Assert.Equal(0, process.ExitCode);
        Assert.Contains("in 200 parts", output, StringComparison.Ordinal);
    }

    private Task<ObjectManifest> WriteAsync(byte[] data) => _store.WriteAsync(Tenant, Document, new MemoryStream(data), Ct);

    private async Task<byte[]> ReadAsync(long offset = 0, long? count = null)
    {
        using var destination = new MemoryStream();
        await _store.ReadAsync(Tenant, Document, destination, offset, count, Ct);
        return destination.ToArray();
    }

    private string GetPartPath(ObjectManifest manifest, long index) =>
        _storage.GetPartPath(Tenant, Document, manifest.Version, index);

    /// <summary>Gives one full batch and then fails, as a dropped upload does.</summary>
    private sealed class BrokenStream : MemoryStream
    {
        public BrokenStream()
            : base(new byte[PartSize * EnvelopeBatch.MaxCount])
        {
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var read = await base.ReadAsync(buffer, cancellationToken);
            return read > 0 ? read : throw new IOException("The connection is closed.");
        }
    }
}
