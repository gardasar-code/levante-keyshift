using System.Security.Cryptography;
using System.Text;
using System.Text.Json.Nodes;
using GoDaddy.Asherah.AppEncryption;
using GoDaddy.Asherah.AppEncryption.Exceptions;
using GoDaddy.Asherah.AppEncryption.Kms;
using GoDaddy.Asherah.AppEncryption.Persistence;
using Newtonsoft.Json.Linq;

namespace Levante.Keyshift.Tests.OtherLibraries;

/// <summary>Columns of a record of Asherah.</summary>
public sealed record AsherahColumns(string PartitionId, byte[] Record);

public sealed class AsherahTests : MoveTests<AsherahColumns>
{
    private const string Product = "shop";
    private const string Service = "documents";

    private readonly StaticKeyManagementServiceImpl _kms = new(RandomNumberGenerator.GetHexString(32));
    private readonly InMemoryMetastoreImpl<JObject> _metastore = new();
    private readonly SessionFactory _sessions;

    public AsherahTests() => _sessions = CreateSessions(Product, Service, _metastore);

    [Fact]
    public Task Should_Not_Move_Record_When_It_Is_Damaged() => AssertDamagedIsNotMovedAsync(static old =>
    {
        var record = JsonNode.Parse(old.Record)!;
        record["Data"] = Convert.ToBase64String(Flip(Convert.FromBase64String((string)record["Data"]!), 0));
        return old with { Record = Encoding.UTF8.GetBytes(record.ToJsonString()) };
    });

    /// <summary>The guide lists what must stay the same and available until the end of the move.</summary>
    [Theory]
    [InlineData(Product, Service, "tenant-1", true, true)]
    [InlineData("other", Service, "tenant-1", true, false)]
    [InlineData(Product, "other", "tenant-1", true, false)]
    [InlineData(Product, Service, "tenant-2", true, false)]
    [InlineData(Product, Service, "tenant-1", false, false)]
    public async Task Should_Read_Record_Only_When_Names_And_Metastore_Are_The_Same(
        string product, string service, string partition, bool sameMetastore, bool readable)
    {
        using var writer = _sessions.GetSessionBytes("tenant-1");
        var record = await writer.EncryptAsync(Encoding.UTF8.GetBytes(Original));
        using var sessions = CreateSessions(product, service, sameMetastore ? _metastore : new InMemoryMetastoreImpl<JObject>());
        using var reader = sessions.GetSessionBytes(partition);

        if (readable)
        {
            Assert.Equal(Original, Encoding.UTF8.GetString(await reader.DecryptAsync(record)));
        }
        else
        {
            await Assert.ThrowsAsync<MetadataMissingException>(() => reader.DecryptAsync(record));
        }
    }

    private protected override async Task<AsherahColumns> EncryptOldAsync(Guid tenantId, string text)
    {
        var partition = $"tenant-{tenantId:N}";
        using var session = _sessions.GetSessionBytes(partition);
        return new(partition, await session.EncryptAsync(Encoding.UTF8.GetBytes(text)));
    }

    private protected override async Task<byte[]> ReadOldAsync(Document<AsherahColumns> document, CancellationToken ct)
    {
        using var session = _sessions.GetSessionBytes(document.Old.PartitionId);
        return await session.DecryptAsync(document.Old.Record);
    }

    protected override void Dispose(bool disposing)
    {
        _sessions.Dispose();
        _kms.Dispose();
        base.Dispose(disposing);
    }

    private SessionFactory CreateSessions(string product, string service, IMetastore<JObject> metastore) => SessionFactory
        .NewBuilder(product, service)
        .WithMetastore(metastore)
        .WithNeverExpiredCryptoPolicy()
        .WithKeyManagementService(_kms)
        .Build();
}
