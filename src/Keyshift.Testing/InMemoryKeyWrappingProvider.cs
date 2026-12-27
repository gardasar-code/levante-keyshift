using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using System.Text;

namespace Levante.Keyshift.Testing;

/// <summary>
/// Test KMS on AES-256-GCM with key versions, context binding and rewrapping. Keys are kept in process memory.
/// Not for production.
/// </summary>
/// <param name="providerId">Provider name.</param>
public sealed class InMemoryKeyWrappingProvider(string providerId)
    : IKeyWrappingProvider, IBatchKeyWrappingProvider, IIndexKeyProvider, IKeyRouteValidator
{
    private const string TenantMarker = "{tenant}";
    private const int TenantLength = 32;
    private const int KeySize = 32;
    private const int VersionSize = sizeof(int);
    private const int NonceSize = 12;
    private const int TagSize = 16;
    private const int WrappedSize = VersionSize + NonceSize + SecretKey.Size + TagSize;

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdef");

    private readonly ConcurrentDictionary<string, byte[][]> _keys = new(StringComparer.Ordinal);

    /// <inheritdoc/>
    public string ProviderId { get; } = providerId;

    /// <inheritdoc/>
    public ProviderCapabilities Capabilities =>
        ProviderCapabilities.Rewrap | ProviderCapabilities.ContextBinding | ProviderCapabilities.Batch
        | ProviderCapabilities.SearchIndex;

    /// <summary>Adds a key with a random value.</summary>
    /// <param name="keyId">Logical key name.</param>
    /// <returns>This provider.</returns>
    public InMemoryKeyWrappingProvider AddKey(string keyId) => AddKey(keyId, RandomNumberGenerator.GetBytes(KeySize));

    /// <summary>Adds a key with the given value, for example to survive a test process restart.</summary>
    /// <param name="keyId">Logical key name.</param>
    /// <param name="keyMaterial">Exactly 32 bytes.</param>
    /// <returns>This provider.</returns>
    /// <exception cref="ArgumentException">The key already exists or has an invalid length.</exception>
    public InMemoryKeyWrappingProvider AddKey(string keyId, ReadOnlySpan<byte> keyMaterial)
    {
        if (keyMaterial.Length != KeySize)
        {
            throw new ArgumentException("LKS5301: a test KMS key must be exactly 32 bytes.", nameof(keyMaterial));
        }

        return _keys.TryAdd(keyId, [keyMaterial.ToArray()])
            ? this
            : throw new ArgumentException("LKS5302: a key with this name already exists.", nameof(keyId));
    }

    /// <summary>Creates a new key version. Old versions remain available for reading.</summary>
    /// <param name="keyId">Logical key name.</param>
    public void RotateKey(string keyId) =>
        _keys.AddOrUpdate(
            keyId,
            static _ => throw new KeyNotFoundException("LKS5303: the key does not exist."),
            static (_, versions) => [.. versions, RandomNumberGenerator.GetBytes(KeySize)]);

    /// <inheritdoc/>
    public bool CanServe(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        return keyId.Split(TenantMarker) is [var prefix, var suffix]
            ? _keys.Keys.Any(x => x.Length == prefix.Length + TenantLength + suffix.Length
                && x.StartsWith(prefix, StringComparison.Ordinal)
                && x.EndsWith(suffix, StringComparison.Ordinal)
                && !x.AsSpan(prefix.Length, TenantLength).ContainsAnyExcept(HexDigits))
            : _keys.ContainsKey(keyId);
    }

    /// <inheritdoc/>
    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataKey);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult(Wrap(dataKey, context));
    }

    /// <inheritdoc/>
    public Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        cancellationToken.ThrowIfCancellationRequested();
        Unwrap(wrappedKey.Span, destination, context);
        return Task.CompletedTask;
    }

    /// <inheritdoc/>
    public Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        using var dataKey = SecretKey.CreateEmpty();
        var version = Unwrap(wrappedKey.Span, dataKey, context);
        return Task.FromResult(version == GetVersions(context.KeyId).Length
            ? RewrapResult.Unchanged
            : RewrapResult.Changed(Wrap(dataKey, context)));
    }

    /// <inheritdoc/>
    public Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
        string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        cancellationToken.ThrowIfCancellationRequested();
        return Task.FromResult<IReadOnlyList<WrapBatchResult>>(
            [.. items.Select(x => new WrapBatchResult(Wrap(x.DataKey, new WrapContext(keyId, x.Binding))))]);
    }

    /// <inheritdoc/>
    public Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
        string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        cancellationToken.ThrowIfCancellationRequested();
        _ = GetVersions(keyId);
        return Task.FromResult<IReadOnlyList<UnwrapBatchResult>>([.. items.Select(x =>
        {
            try
            {
                Unwrap(x.WrappedKey.Span, x.Destination, new WrapContext(keyId, x.Binding));
                return default(UnwrapBatchResult);
            }
            catch (KeyProviderException exception)
            {
                return new UnwrapBatchResult(exception);
            }
        })]);
    }

    /// <inheritdoc/>
    [Experimental(SearchIndexDiagnostics.ExperimentalId)]
    public Task<IReadOnlyList<IndexKeyResult>> ComputeIndexBatchAsync(
        string keyId, IReadOnlyList<ReadOnlyMemory<byte>> digests, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(digests);
        cancellationToken.ThrowIfCancellationRequested();
        var key = GetVersions(keyId)[0];
        return Task.FromResult<IReadOnlyList<IndexKeyResult>>(
            [.. digests.Select(x => new IndexKeyResult(HMACSHA256.HashData(key, x.Span)))]);
    }

    /// <inheritdoc/>
    /// <remarks>Every instance has its own keys, and the provider name is unique in the application.</remarks>
    [Experimental(SearchIndexDiagnostics.ExperimentalId)]
    public IReadOnlyList<string> GetKeyAddresses(string keyId) => [$"{ProviderId}/{keyId}"];

    private static byte[] GetAssociatedData(WrapContext context) =>
        [.. Encoding.UTF8.GetBytes(context.KeyId), 0, .. context.Binding.Span];

    private static KeyProviderException Rejected() =>
        new(KeyshiftErrorCode.ProviderRejected, "the test KMS rejected the wrapped key.");

    private byte[] Wrap(SecretKey dataKey, WrapContext context)
    {
        var versions = GetVersions(context.KeyId);
        var result = new byte[WrappedSize];
        BinaryPrimitives.WriteInt32BigEndian(result, versions.Length);
        var nonce = result.AsMemory(VersionSize, NonceSize);
        RandomNumberGenerator.Fill(nonce.Span);
        var state = (Key: versions[^1], Nonce: nonce, Result: result, Aad: GetAssociatedData(context));
        dataKey.Read(state, static (bytes, x) =>
        {
            using var aes = new AesGcm(x.Key, TagSize);
            aes.Encrypt(
                x.Nonce.Span,
                bytes,
                x.Result.AsSpan(VersionSize + NonceSize, SecretKey.Size),
                x.Result.AsSpan(WrappedSize - TagSize),
                x.Aad);
        });
        return result;
    }

    private int Unwrap(ReadOnlySpan<byte> wrappedKey, SecretKey destination, WrapContext context)
    {
        var versions = GetVersions(context.KeyId);
        var version = wrappedKey.Length == WrappedSize ? BinaryPrimitives.ReadInt32BigEndian(wrappedKey) : 0;
        if (version < 1 || version > versions.Length)
        {
            throw Rejected();
        }

        Span<byte> dataKey = stackalloc byte[SecretKey.Size];
        try
        {
            using var aes = new AesGcm(versions[version - 1], TagSize);
            aes.Decrypt(
                wrappedKey.Slice(VersionSize, NonceSize),
                wrappedKey.Slice(VersionSize + NonceSize, SecretKey.Size),
                wrappedKey[^TagSize..],
                dataKey,
                GetAssociatedData(context));
            destination.Import(dataKey);
            return version;
        }
        catch (AuthenticationTagMismatchException)
        {
            throw Rejected();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    private byte[][] GetVersions(string keyId) =>
        _keys.TryGetValue(keyId, out var versions)
            ? versions
            : throw new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "the key is unavailable in test KMS.");
}
