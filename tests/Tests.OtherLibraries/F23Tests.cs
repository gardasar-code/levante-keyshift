using System.Security.Cryptography;
using System.Text;
using F23.EnvelopeEncryption;

namespace Levante.Keyshift.Tests.OtherLibraries;

/// <summary>Columns of a record of F23.EnvelopeEncryption.</summary>
public sealed record F23Columns(string KeyId, byte[] Key, string Algorithm, byte[] Iv, byte[] Ciphertext);

public sealed class F23Tests : MoveTests<F23Columns>
{
    private readonly RsaKeyService _keys = new();
    private readonly EnvelopeEncryptionService _f23;

    public F23Tests() => _f23 = new(new AesCbcContentEncryptionService(), _keys);

    /// <summary>The guide warns about this: the cipher has no authentication, so the changed text is moved as if it were right.</summary>
    [Fact]
    public async Task Should_Move_Changed_Text_When_Record_Was_Tampered_With()
    {
        var id = (await AddAsync(count: 1))[0];
        var old = Store.Read(id).Old;
        Store.UpdateOld(id, old with { Iv = Flip(old.Iv, 0) });

        Assert.Empty(await MoveAsync());

        // 'o' with the lowest bit flipped is 'n'.
        Assert.Equal("nriginal text", await ReadAsync(Store.Read(id)));
    }

    [Fact]
    public async Task Should_Need_Old_Key_Version_When_Key_Was_Rotated()
    {
        var id = (await AddAsync(count: 1))[0];
        var first = _keys.Current;
        _keys.Rotate();
        Assert.Equal(Original, Encoding.UTF8.GetString(await ReadOldAsync(Store.Read(id), Ct)));

        _keys.Delete(first);

        Assert.Equal([id], await MoveAsync());
        Assert.Null(Store.Read(id).Envelope);
    }

    private protected override async Task<F23Columns> EncryptOldAsync(Guid tenantId, string text)
    {
        var record = await _f23.EncryptContentStringWithNewKeyAsync(text, Ct);
        return new(record.Key.KeyId, record.Key.Key, record.Key.Algorithm, record.Value.Iv, record.Value.Ciphertext);
    }

    private protected override async Task<byte[]> ReadOldAsync(Document<F23Columns> document, CancellationToken ct)
    {
        var old = document.Old;
        var record = new EncryptedKeyAndValue(
            new EncryptedKey(old.KeyId, old.Key, old.Algorithm), new EncryptedValue(old.Iv, old.Ciphertext));
        return Encoding.UTF8.GetBytes(await _f23.DecryptContentStringAsync(record, ct));
    }

    protected override void Dispose(bool disposing)
    {
        _keys.Dispose();
        base.Dispose(disposing);
    }

    /// <summary>Stands in for the key storage: every version of the key has its own identifier.</summary>
    private sealed class RsaKeyService : IContentKeyEncryptionService, IDisposable
    {
        private readonly Dictionary<string, RSA> _versions = [];

        public RsaKeyService() => Rotate();

        public string Current { get; private set; } = "";

        public void Rotate()
        {
            Current = $"key/{Guid.NewGuid():N}";
            _versions.Add(Current, RSA.Create(2048));
        }

        public void Delete(string version)
        {
            _versions.Remove(version, out var key);
            key!.Dispose();
        }

        public Task<EncryptedKey> EncryptContentEncryptionKeyAsync(byte[] key, CancellationToken cancellationToken) => Task.FromResult(
            new EncryptedKey(Current, _versions[Current].Encrypt(key, RSAEncryptionPadding.OaepSHA256), "RSA-OAEP-256"));

        public async Task<IList<EncryptedKey>> EncryptContentEncryptionKeysAsync(
            IList<byte[]> keys, CancellationToken cancellationToken) =>
            await Task.WhenAll(keys.Select(x => EncryptContentEncryptionKeyAsync(x, cancellationToken)));

        public Task<byte[]> DecryptContentEncryptionKeyAsync(EncryptedKey key, CancellationToken cancellationToken) =>
            Task.FromResult(_versions[key.KeyId].Decrypt(key.Key, RSAEncryptionPadding.OaepSHA256));

        public void Dispose()
        {
            foreach (var key in _versions.Values)
            {
                key.Dispose();
            }
        }
    }
}
