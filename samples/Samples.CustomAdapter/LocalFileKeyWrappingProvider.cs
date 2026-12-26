using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace Levante.Keyshift.Samples.CustomAdapter;

/// <summary>
/// Sample of a KMS adapter. The "KMS" is a local file of AES-256 keys with versions. <b>Not for production:</b> the keys lie next to
/// the application, so whoever steals its disk or a backup gets both the data and the keys. A real KMS never gives its keys away.
/// </summary>
/// <remarks>
/// <para>The file is read on every call. This stands for the request to a real KMS: it can fail, be canceled and see a rotation
/// without a restart. The object has no mutable state and is therefore thread-safe.</para>
/// <para>Layout of a wrapped key: format (1 byte), key version (4), nonce (12), encrypted data key (32), tag (16). The
/// tag also covers the format, the version, the key name and the binding.</para>
/// <para><see cref="IBatchKeyWrappingProvider"/> is optional and not implemented: the core then calls the adapter for each
/// record.</para>
/// </remarks>
internal sealed class LocalFileKeyWrappingProvider : IKeyWrappingProvider, IKeyRouteValidator
{
    private const string TenantMarker = "{tenant}";
    private const int TenantLength = 32;
    private const byte Format = 1;
    private const int NonceOffset = 1 + sizeof(int);
    private const int NonceSize = 12;
    private const int DataKeyOffset = NonceOffset + NonceSize;
    private const int TagOffset = DataKeyOffset + SecretKey.Size;
    private const int WrappedSize = TagOffset + LocalKeyFileContent.TagSize;

    private static readonly SearchValues<char> HexDigits = SearchValues.Create("0123456789abcdef");

    private readonly string _keysFile;
    private readonly HashSet<string> _keyIds;
    private readonly Func<string, CancellationToken, Task<LocalKeyFileContent>> _readKeys;

    /// <param name="providerId">Logical name. The core checks it.</param>
    /// <param name="options">Options that have passed validation. Copied: later changes have no effect.</param>
    /// <param name="readKeys">Replaces the call to the "KMS" in tests.</param>
    public LocalFileKeyWrappingProvider(
        string providerId,
        LocalFileKmsOptions options,
        Func<string, CancellationToken, Task<LocalKeyFileContent>>? readKeys = null)
    {
        ProviderId = providerId;
        _keysFile = options.KeysFile;
        _keyIds = new HashSet<string>(options.KeyIds, StringComparer.Ordinal);
        _readKeys = readKeys ?? LocalKeyFile.ReadAsync;
    }

    public string ProviderId { get; }

    public ProviderCapabilities Capabilities => ProviderCapabilities.Rewrap | ProviderCapabilities.ContextBinding;

    /// <summary>
    /// Answers from the options, without reading the file. For a template it is enough that one tenant has a key: a missing key of
    /// another tenant is found on the call.
    /// </summary>
    public bool CanServe(string keyId)
    {
        ArgumentNullException.ThrowIfNull(keyId);
        return keyId.Split(TenantMarker) is [var prefix, var suffix]
            ? _keyIds.Any(x => x.Length == prefix.Length + TenantLength + suffix.Length
                && x.StartsWith(prefix, StringComparison.Ordinal)
                && x.EndsWith(suffix, StringComparison.Ordinal)
                && !x.AsSpan(prefix.Length, TenantLength).ContainsAnyExcept(HexDigits))
            : _keyIds.Contains(keyId);
    }

    public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataKey);
        return CallAsync(
            context,
            keys =>
            {
                var wrapped = new byte[WrappedSize];
                var version = GetLatestVersion(keys, context);
                using var cipher = keys.CreateCipher(context.KeyId, version)!;

                // The bytes of the data key are visible only inside the callback and are not copied.
                dataKey.Read(
                    (Cipher: cipher, Version: version, Context: context, Wrapped: wrapped),
                    static (bytes, x) => Encrypt(x.Cipher, x.Version, bytes, x.Context, x.Wrapped));
                return wrapped;
            },
            cancellationToken);
    }

    public async Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        CheckWrappedKey(wrappedKey.Span);
        await CallAsync(
            context,
            keys =>
            {
                Span<byte> dataKey = stackalloc byte[SecretKey.Size];
                try
                {
                    Decrypt(keys, wrappedKey.Span, context, dataKey);

                    // The last step: after a failure the destination must stay empty.
                    destination.Import(dataKey);
                    return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(dataKey);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A real KMS often rewraps on its side, and the data key does not leave it. If it cannot, decrypt and encrypt like here.
    /// </summary>
    public async Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        CheckWrappedKey(wrappedKey.Span);
        return await CallAsync(
            context,
            keys =>
            {
                Span<byte> dataKey = stackalloc byte[SecretKey.Size];
                try
                {
                    var version = Decrypt(keys, wrappedKey.Span, context, dataKey);
                    var latest = GetLatestVersion(keys, context);

                    // Without comparing versions every repeated migration would rewrite all records.
                    if (version == latest)
                    {
                        return RewrapResult.Unchanged;
                    }

                    var updated = new byte[WrappedSize];
                    using var cipher = keys.CreateCipher(context.KeyId, latest)!;
                    Encrypt(cipher, latest, dataKey, context, updated);
                    return RewrapResult.Changed(updated);
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(dataKey);
                }
            },
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The only place that calls the "KMS" and maps its failures. The original exceptions are not passed on: their messages contain
    /// the path of the file.
    /// </summary>
    private async Task<T> CallAsync<T>(
        WrapContext context, Func<LocalKeyFileContent, T> operation, CancellationToken cancellationToken)
    {
        // An error in the calling code, not a failure of the KMS. The core always passes the binding to this adapter.
        if (context.Binding.Length != SHA256.HashSizeInBytes)
        {
            throw new ArgumentException("The binding must be exactly 32 bytes.", nameof(context));
        }

        if (!_keyIds.Contains(context.KeyId))
        {
            throw KeyUnavailable();
        }

        try
        {
            using var keys = await _readKeys(_keysFile, cancellationToken).ConfigureAwait(false);
            return operation(keys);
        }
        catch (IOException exception)
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderUnavailable,
                $"the key file cannot be read ({exception.GetType().Name}).",
                isTransient: true);
        }
        catch (UnauthorizedAccessException)
        {
            throw KeyUnavailable();
        }
        catch (InvalidDataException)
        {
            throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "the key file is damaged.");
        }
    }

    private static int GetLatestVersion(LocalKeyFileContent keys, WrapContext context) =>
        keys.GetLatestVersion(context.KeyId) is > 0 and var version ? version : throw KeyUnavailable();

    private static void Encrypt(
        AesGcm cipher, int version, ReadOnlySpan<byte> dataKey, WrapContext context, Span<byte> wrapped)
    {
        wrapped[0] = Format;
        BinaryPrimitives.WriteInt32BigEndian(wrapped[1..], version);

        // A random nonce of 12 bytes is safe for up to 2^32 wraps with one key version: rotate the key before that.
        var nonce = wrapped.Slice(NonceOffset, NonceSize);
        RandomNumberGenerator.Fill(nonce);
        cipher.Encrypt(
            nonce, dataKey, wrapped[DataKeyOffset..TagOffset], wrapped[TagOffset..], GetAssociatedData(wrapped, context));
    }

    /// <returns>The key version of the wrapped key.</returns>
    private static int Decrypt(
        LocalKeyFileContent keys, ReadOnlySpan<byte> wrapped, WrapContext context, Span<byte> dataKey)
    {
        // First of all: a missing key must not look like a damaged record.
        GetLatestVersion(keys, context);
        var version = BinaryPrimitives.ReadInt32BigEndian(wrapped[1..]);
        using var cipher = keys.CreateCipher(context.KeyId, version) ?? throw Rejected();
        try
        {
            cipher.Decrypt(
                wrapped.Slice(NonceOffset, NonceSize),
                wrapped[DataKeyOffset..TagOffset],
                wrapped[TagOffset..],
                dataKey,
                GetAssociatedData(wrapped, context));
            return version;
        }
        catch (AuthenticationTagMismatchException)
        {
            throw Rejected();
        }
    }

    /// <summary>The header has a fixed length and the name has no zero bytes, so different pairs of a name and a binding never give the same bytes.</summary>
    private static byte[] GetAssociatedData(ReadOnlySpan<byte> wrapped, WrapContext context) =>
        [.. wrapped[..NonceOffset], .. Encoding.ASCII.GetBytes(context.KeyId), 0, .. context.Binding.Span];

    /// <summary>The bytes come from the storage of the application and are not trusted. Garbage is not worth a call to the KMS.</summary>
    private static void CheckWrappedKey(ReadOnlySpan<byte> wrapped)
    {
        if (wrapped.Length != WrappedSize || wrapped[0] != Format)
        {
            throw Rejected();
        }
    }

    /// <summary>One answer for a missing key, a missing name in the options and denied access.</summary>
    private static KeyProviderException KeyUnavailable() =>
        new(KeyshiftErrorCode.KeyUnavailable, "the key is unavailable.");

    /// <summary>One answer for a damaged wrapped key, a removed key version and a foreign context.</summary>
    private static KeyProviderException Rejected() =>
        new(KeyshiftErrorCode.ProviderRejected, "the wrapped key was rejected.");
}
