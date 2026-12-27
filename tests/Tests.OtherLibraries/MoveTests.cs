using System.Text;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.OtherLibraries;

/// <summary>Steps from docs/operations/from-another-library.md that are the same for every library.</summary>
/// <typeparam name="TOld">Columns of the old library.</typeparam>
public abstract class MoveTests<TOld> : IDisposable
{
    private protected const string Original = "original text";
    private const string Updated = "updated text";
    private const int BatchSize = 2;

    private readonly ServiceProvider _services = new ServiceCollection()
        .AddSingleton<IKeyWrappingProvider>(new InMemoryKeyWrappingProvider("kms").AddKey("documents"))
        .AddKeyshift(static x => x.Policies.Add(new PolicyOptions
        {
            Purpose = "document.text",
            Write = new RouteOptions { ProviderId = "kms", KeyId = "documents" },
        }))
        .BuildServiceProvider();

    private protected static CancellationToken Ct => TestContext.Current.CancellationToken;

    private protected static Guid Tenant { get; } = Guid.NewGuid();

    private protected DocumentStore<TOld> Store { get; } = new();

    private IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

    /// <summary>Encrypts with the old library.</summary>
    private protected abstract Task<TOld> EncryptOldAsync(Guid tenantId, string text);

    /// <summary>The reading code from the guide.</summary>
    private protected abstract Task<byte[]> ReadOldAsync(Document<TOld> document, CancellationToken ct);

    [Fact]
    public async Task Should_Read_Moved_Records_When_They_Were_Written_By_Old_Library()
    {
        var ids = await AddAsync(count: 5);

        Assert.Empty(await MoveAsync());

        foreach (var id in ids)
        {
            var document = Store.Read(id);
            Assert.Equal(2, document.Revision);
            Assert.Equal(Original, await ReadAsync(document));
            Assert.Equal(Original, Encoding.UTF8.GetString(await ReadOldAsync(document, Ct)));
            Assert.True(await CreateMover().IsMatchAsync(document, Ct));
        }
    }

    /// <summary>The job has read the old record, then the application saves a new value in both columns.</summary>
    [Fact]
    public async Task Should_Keep_New_Value_When_Record_Is_Updated_During_Move()
    {
        var id = (await AddAsync(count: 1))[0];
        var old = await EncryptOldAsync(Tenant, Updated);
        var envelope = await EncryptAsync(id, Updated);

        await CreateMover(_ => Store.Update(id, old, envelope)).MoveAsync(BatchSize, maxSkipped: 0, Ct);

        var document = Store.Read(id);
        Assert.Equal(2, document.Revision);
        Assert.Equal(Updated, await ReadAsync(document));
        Assert.True(await CreateMover().IsMatchAsync(document, Ct));
    }

    [Fact]
    public async Task Should_Move_Record_On_Next_Run_When_Another_Column_Changes_During_Move()
    {
        var id = (await AddAsync(count: 1))[0];

        await CreateMover(_ => Store.Touch(id)).MoveAsync(BatchSize, maxSkipped: 0, Ct);
        Assert.Null(Store.Read(id).Envelope);

        await MoveAsync();
        Assert.Equal(Original, await ReadAsync(Store.Read(id)));
    }

    /// <summary>An instance of the previous version changes only the old record and does not increase the revision.</summary>
    [Fact]
    public async Task Should_Find_Stale_Envelope_When_Previous_Version_Wrote_Only_Old_Record()
    {
        var id = (await AddAsync(count: 1))[0];
        await MoveAsync();

        Store.UpdateOld(id, await EncryptOldAsync(Tenant, Updated));

        Assert.False(await CreateMover().IsMatchAsync(Store.Read(id), Ct));
    }

    /// <summary>An unavailable old KMS looks like damaged records, so the job must not go through the whole table.</summary>
    [Fact]
    public async Task Should_Stop_When_Too_Many_Records_Are_Unreadable()
    {
        await AddAsync(count: 5);
        var reads = 0;
        var mover = CreateMover(_ =>
        {
            reads++;
            throw new TaskCanceledException("Timeout of the old KMS.");
        });

        await Assert.ThrowsAsync<InvalidOperationException>(() => mover.MoveAsync(BatchSize, maxSkipped: 2, Ct));

        Assert.Equal(3, reads);
        Assert.Equal(5, (await Store.ReadUnmovedAsync(Guid.Empty, 10, Ct)).Count);
    }

    public void Dispose()
    {
        Dispose(disposing: true);
        GC.SuppressFinalize(this);
    }

    protected virtual void Dispose(bool disposing) => _services.Dispose();

    /// <summary>Damages one record out of three and checks that only this one stays where it was.</summary>
    private protected async Task AssertDamagedIsNotMovedAsync(Func<TOld, TOld> damage)
    {
        var ids = await AddAsync(count: 3);
        Store.UpdateOld(ids[1], damage(Store.Read(ids[1]).Old));

        Assert.Equal([ids[1]], await MoveAsync());

        Assert.Null(Store.Read(ids[1]).Envelope);
        Assert.Equal(1, Store.Read(ids[1]).Revision);
        Assert.Equal(Original, await ReadAsync(Store.Read(ids[0])));
        Assert.Equal(Original, await ReadAsync(Store.Read(ids[2])));
    }

    /// <summary>Records written before the envelope column appeared.</summary>
    private protected async Task<IReadOnlyList<Guid>> AddAsync(int count)
    {
        for (var i = 0; i < count; i++)
        {
            Store.Add(Guid.NewGuid(), Tenant, await EncryptOldAsync(Tenant, Original));
        }

        return [.. (await Store.ReadUnmovedAsync(Guid.Empty, count, Ct)).Select(static x => x.Id)];
    }

    private protected Task<List<Guid>> MoveAsync() => CreateMover().MoveAsync(BatchSize, maxSkipped: 1, Ct);

    private protected async Task<string> ReadAsync(Document<TOld> document)
    {
        using var text = await Encryptor.DecryptAsync(
            document.Envelope!, DocumentMover<TOld>.CreateContext(document.Id, document.TenantId), Ct);
        return Encoding.UTF8.GetString(text.Span);
    }

    private protected static byte[] Flip(byte[] bytes, int index)
    {
        var changed = bytes.ToArray();
        changed[index] ^= 1;
        return changed;
    }

    private Task<byte[]> EncryptAsync(Guid id, string text) =>
        Encryptor.EncryptAsync(Encoding.UTF8.GetBytes(text), DocumentMover<TOld>.CreateContext(id, Tenant), Ct);

    /// <param name="afterRead">Runs when the job has read the old record and has not written the new one yet.</param>
    private DocumentMover<TOld> CreateMover(Action<Document<TOld>>? afterRead = null) => new(
        Store,
        Encryptor,
        async (document, ct) =>
        {
            var text = await ReadOldAsync(document, ct);
            afterRead?.Invoke(document);
            return text;
        });
}
