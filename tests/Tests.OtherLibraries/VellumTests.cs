using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.DependencyInjection;
using Vellum;
using Vellum.InMemory;
using Vellum.Static;

namespace Levante.Keyshift.Tests.OtherLibraries;

/// <summary>Columns of a record of Vellum.</summary>
public sealed record VellumColumns(
    byte[] Ciphertext, byte[] Nonce, string WrappedDek, string ProviderVersion, Guid KeyId, int FormatVersion);

/// <summary>Records of format 2, which are bound to the scope.</summary>
public sealed class VellumTests() : VellumMoveTests(bindScope: true)
{
    [Fact]
    public async Task Should_Not_Read_Record_When_Scope_Is_Foreign()
    {
        var document = await AddForeignAsync();
        Assert.Equal(2, document.Old.FormatVersion);

        await Assert.ThrowsAsync<CryptographicException>(() => ReadOldAsync(document, Ct));
        Assert.Equal([document.Id], await MoveAsync());
    }

    /// <summary>A column for the format was forgotten: the constructor then takes format 1.</summary>
    [Fact]
    public async Task Should_Not_Read_Record_When_Format_Version_Is_Lost()
    {
        var document = Store.Read((await AddAsync(count: 1))[0]);

        await Assert.ThrowsAsync<CryptographicException>(
            () => ReadOldAsync(document with { Old = document.Old with { FormatVersion = 1 } }, Ct));
    }
}

/// <summary>Records of format 1, which are not bound to the scope.</summary>
public sealed class VellumUnboundTests() : VellumMoveTests(bindScope: false)
{
    /// <summary>The guide warns about this: successful decryption does not prove whose record it is.</summary>
    [Fact]
    public async Task Should_Read_Record_When_Scope_Is_Foreign()
    {
        var document = await AddForeignAsync();
        Assert.Equal(1, document.Old.FormatVersion);

        Assert.Equal(Original, Encoding.UTF8.GetString(await ReadOldAsync(document, Ct)));
        Assert.Empty(await MoveAsync());
    }
}

public abstract class VellumMoveTests : MoveTests<VellumColumns>
{
    private readonly ServiceProvider _vellum;
    private readonly AsyncServiceScope _scope;

    private protected VellumMoveTests(bool bindScope)
    {
        _vellum = new ServiceCollection()
            .AddLogging()
            .AddVellum(x => x.BindScopeToCiphertext = bindScope)
            .AddStaticProvider(static x => x.Base64Key = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)))
            .AddInMemoryStore()
            .BuildServiceProvider();
        _scope = _vellum.CreateAsyncScope();
    }

    private IPayloadEncryptor Vellum => _scope.ServiceProvider.GetRequiredService<IPayloadEncryptor>();

    [Fact]
    public Task Should_Not_Move_Record_When_It_Is_Damaged() =>
        AssertDamagedIsNotMovedAsync(static old => old with { Ciphertext = Flip(old.Ciphertext, 0) });

    /// <summary>The copy of the key in the record does not fit, so the right one comes from the key table by <c>KeyId</c>.</summary>
    [Fact]
    public async Task Should_Need_Key_Id_When_Key_Copy_In_Record_Is_Stale()
    {
        var document = Store.Read((await AddAsync(count: 1))[0]);
        var other = await EncryptOldAsync(Guid.NewGuid(), Original);
        var stale = document.Old with { WrappedDek = other.WrappedDek };

        Assert.Equal(Original, Encoding.UTF8.GetString(await ReadOldAsync(document with { Old = stale }, Ct)));
        await Assert.ThrowsAnyAsync<CryptographicException>(
            () => ReadOldAsync(document with { Old = stale with { KeyId = Guid.Empty } }, Ct));
    }

    /// <summary>A record of one tenant in a row of another.</summary>
    private protected async Task<Document<VellumColumns>> AddForeignAsync()
    {
        var id = Guid.NewGuid();
        Store.Add(id, Tenant, await EncryptOldAsync(Guid.NewGuid(), Original));
        return Store.Read(id);
    }

    private protected override async Task<VellumColumns> EncryptOldAsync(Guid tenantId, string text)
    {
        var record = await Vellum.EncryptAsync(Encoding.UTF8.GetBytes(text), $"tenant:{tenantId}", Ct);
        return new(
            record.Ciphertext,
            record.Nonce,
            record.WrappedDek.Ciphertext,
            record.WrappedDek.ProviderVersion,
            record.KeyId,
            record.FormatVersion);
    }

    private protected override Task<byte[]> ReadOldAsync(Document<VellumColumns> document, CancellationToken ct)
    {
        var old = document.Old;
        var record = new EncryptedPayload(
            old.Ciphertext, old.Nonce, new WrappedKey(old.WrappedDek, old.ProviderVersion), old.KeyId, old.FormatVersion);
        return Vellum.DecryptAsync(record, $"tenant:{document.TenantId}", ct);
    }

    protected override void Dispose(bool disposing)
    {
        _scope.Dispose();
        _vellum.Dispose();
        base.Dispose(disposing);
    }
}
