using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Vault;

/// <summary>Key provider on HashiCorp Vault or OpenBao Transit.</summary>
internal sealed class VaultTransitProvider
    : IKeyWrappingProvider, IBatchKeyWrappingProvider, IIndexKeyProvider, IKeyRouteValidator, IDisposable
{
    private readonly TransitKeyMap _keys;
    private readonly VaultTelemetry _telemetry;
    private readonly TransitClient _client;
    private readonly string _keysAddress;

    /// <exception cref="OptionsValidationException">The options are invalid.</exception>
    public VaultTransitProvider(
        string providerId,
        VaultTransitOptions options,
        IMeterFactory? meterFactory,
        TimeProvider timeProvider,
        ITlsConnector? connector = null)
    {
        var errors = VaultTransitOptionsValidator.Validate(options);
        if (connector is not null && options.AllowInsecureHttp)
        {
            errors.Add("LKS5421: the required TLS mode is not compatible with AllowInsecureHttp.");
        }

        if (errors.Count > 0)
        {
            throw new OptionsValidationException(providerId, typeof(VaultTransitOptions), errors);
        }

        ProviderId = providerId;
        Capabilities = ProviderCapabilities.Batch
            | ProviderCapabilities.SearchIndex
            | (options.EnableRewrap ? ProviderCapabilities.Rewrap : ProviderCapabilities.None)
            | (options.Keys.Any(static x => x.ContextBinding) ? ProviderCapabilities.ContextBinding : ProviderCapabilities.None);
        _keys = new TransitKeyMap(options.Keys);

        _keysAddress = GetKeysAddress(options);
        _telemetry = new VaultTelemetry(
            providerId, meterFactory, connector?.Mode ?? VaultTelemetry.GetPlatformTlsMode(options.Address!));
        _client = new TransitClient(options, _telemetry, timeProvider, connector);
    }

    public string ProviderId { get; }

    public ProviderCapabilities Capabilities { get; }

    public bool CanServe(string keyId) => _keys.Contains(keyId);

    public IReadOnlyList<string> GetKeyAddresses(string keyId) => [.. _keys.GetNames(keyId).Select(x => _keysAddress + x)];

    public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataKey);
        var key = _keys.Get(context.KeyId);
        using var request = CreateEncryptRequest(dataKey, GetBinding(key, context.Binding));
        return await EncryptAsync(key, request, cancellationToken).ConfigureAwait(false);
    }

    public async Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        var key = _keys.Get(context.KeyId);
        using var response = await DecryptAsync(key, wrappedKey, context, cancellationToken).ConfigureAwait(false);
        ImportPlaintext(response.Span, TransitJson.ReadPlaintext, destination);
    }

    public async Task<RewrapResult> RewrapAsync(
        ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        if (!Capabilities.HasFlag(ProviderCapabilities.Rewrap))
        {
            throw new NotSupportedException("LKS5414: rewrapping is disabled by the EnableRewrap setting.");
        }

        var key = _keys.Get(context.KeyId);
        var updated = key.ContextBinding
            ? await RewrapLocallyAsync(key, wrappedKey, context, cancellationToken).ConfigureAwait(false)
            : await RewrapOnServerAsync(key, wrappedKey, cancellationToken).ConfigureAwait(false);

        // Transit returns new bytes every time. Without comparing versions, a repeated migration is not idempotent.
        return TransitJson.GetVersion(updated).SequenceEqual(TransitJson.GetVersion(wrappedKey.Span))
            ? RewrapResult.Unchanged
            : RewrapResult.Changed(updated);
    }

    public async Task<IReadOnlyList<WrapBatchResult>> WrapBatchAsync(
        string keyId, IReadOnlyList<WrapBatchItem> items, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        var key = _keys.Get(keyId);
        var results = new WrapBatchResult[items.Count];
        if (results.Length == 0)
        {
            return results;
        }

        using var request = TransitJson.CreateBatchRequest(items.Count, 0, (json, i) => items[i].DataKey.Read(
            (Json: json, Binding: GetBinding(key, items[i].Binding)),
            static (bytes, x) => TransitJson.WritePlaintext(x.Json, bytes, x.Binding.Span)));
        using var response = await _client.SendAsync(
            "encrypt", key.Name, request, items.Count, cancellationToken).ConfigureAwait(false);
        var values = TransitJson.ReadBatch(response.Span, "ciphertext"u8, items.Count);
        for (var i = 0; i < results.Length; i++)
        {
            try
            {
                results[i] = values[i] is { } value
                    ? new WrapBatchResult(TransitJson.ReadCiphertextValue(response.Span[value]))
                    : new WrapBatchResult(default, RejectedItem());
            }
            catch (KeyProviderException exception)
            {
                results[i] = new WrapBatchResult(default, exception);
            }
        }

        return results;
    }

    public async Task<IReadOnlyList<UnwrapBatchResult>> UnwrapBatchAsync(
        string keyId, IReadOnlyList<UnwrapBatchItem> items, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(items);
        var key = _keys.Get(keyId);
        var results = new UnwrapBatchResult[items.Count];
        var sent = new List<int>(items.Count);
        var size = 0;
        for (var i = 0; i < results.Length; i++)
        {
            // Such an item is not sent: the server would answer for it, but its bytes may break the request.
            if (!TransitJson.IsWrappedKey(items[i].WrappedKey.Span))
            {
                results[i] = new UnwrapBatchResult(NotTransitCiphertext());
                continue;
            }

            sent.Add(i);
            size += items[i].WrappedKey.Length;
        }

        if (sent.Count == 0)
        {
            return results;
        }

        using var request = TransitJson.CreateBatchRequest(sent.Count, size, (json, i) => TransitJson.WriteCiphertext(
            json, items[sent[i]].WrappedKey.Span, GetBinding(key, items[sent[i]].Binding).Span));
        using var response = await _client.SendAsync(
            "decrypt", key.Name, request, sent.Count, cancellationToken).ConfigureAwait(false);
        var values = TransitJson.ReadBatch(response.Span, "plaintext"u8, sent.Count);
        for (var i = 0; i < values.Length; i++)
        {
            try
            {
                if (values[i] is { } value)
                {
                    ImportPlaintext(response.Span[value], TransitJson.ReadPlaintextValue, items[sent[i]].Destination);
                }
                else
                {
                    results[sent[i]] = new UnwrapBatchResult(RejectedItem());
                }
            }
            catch (KeyProviderException exception)
            {
                results[sent[i]] = new UnwrapBatchResult(exception);
            }
        }

        return results;
    }

    public async Task<IReadOnlyList<IndexKeyResult>> ComputeIndexBatchAsync(
        string keyId, IReadOnlyList<ReadOnlyMemory<byte>> digests, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(digests);
        var key = _keys.Get(keyId);
        var results = new IndexKeyResult[digests.Count];
        if (results.Length == 0)
        {
            return results;
        }

        using var request = TransitJson.CreateBatchRequest(
            digests.Count, 0, (json, i) => json.WriteBase64String("input"u8, digests[i].Span), TransitJson.WriteIndexKeyVersion);
        using var response = await _client.SendAsync(
            "hmac", key.Name, request, digests.Count, cancellationToken).ConfigureAwait(false);
        var values = TransitJson.ReadBatch(response.Span, "hmac"u8, digests.Count);
        for (var i = 0; i < results.Length; i++)
        {
            try
            {
                results[i] = values[i] is { } value
                    ? new IndexKeyResult(TransitJson.ReadIndexValue(response.Span[value]))
                    : new IndexKeyResult(default, RejectedItem());
            }
            catch (KeyProviderException exception)
            {
                results[i] = new IndexKeyResult(default, exception);
            }
        }

        return results;
    }

    public void Dispose()
    {
        _client.Dispose();
        _telemetry.Dispose();
    }

    /// <summary>One spelling for settings that surely lead to the same keys.</summary>
    private static string GetKeysAddress(VaultTransitOptions options)
    {
        var address = options.Address!;

        // The server treats a namespace as the beginning of the path, so it may also be a part of the mount. "root" is the same as none.
        var path = options.Namespace?.TrimEnd('/') is { } value and not "root" ? $"{value}/{options.Mount}" : options.Mount;
        return $"{address.Scheme}://{address.IdnHost.TrimEnd('.')}:{address.Port}/{path}/keys/";
    }

    private static ReadOnlyMemory<byte> GetBinding(TransitKey key, ReadOnlyMemory<byte> binding) =>
        !key.ContextBinding
            ? default
            : binding.IsEmpty
                ? throw new ArgumentException("LKS5415: no context was passed for a key with binding.", nameof(binding))
                : binding;

    private static SensitiveBytes CreateEncryptRequest(SecretKey dataKey, ReadOnlyMemory<byte> binding)
    {
        var state = new RequestState(binding);
        dataKey.Read(state, static (bytes, x) => x.Request = TransitJson.CreateEncryptRequest(bytes, x.Binding.Span));
        return state.Request!;
    }

    private static void ImportPlaintext(
        ReadOnlySpan<byte> source, Action<ReadOnlySpan<byte>, Span<byte>> read, SecretKey destination)
    {
        Span<byte> dataKey = stackalloc byte[TransitJson.DataKeySize];
        try
        {
            read(source, dataKey);
            destination.Import(dataKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    /// <summary>The text of the server is not used: it is not known what it contains.</summary>
    private static KeyProviderException RejectedItem() =>
        new(KeyshiftErrorCode.ProviderRejected, "the KMS rejected this item of the batch.");

    private static SensitiveBytes CreateReencryptRequest(SensitiveBytes response, ReadOnlySpan<byte> binding)
    {
        Span<byte> dataKey = stackalloc byte[TransitJson.DataKeySize];
        try
        {
            TransitJson.ReadPlaintext(response.Span, dataKey);
            return TransitJson.CreateEncryptRequest(dataKey, binding);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

    private static void CheckWrappedKey(ReadOnlySpan<byte> wrappedKey)
    {
        if (!TransitJson.IsWrappedKey(wrappedKey))
        {
            throw NotTransitCiphertext();
        }
    }

    private static KeyProviderException NotTransitCiphertext() =>
        new(KeyshiftErrorCode.ProviderRejected, "the wrapped key does not look like a Transit ciphertext.");

    /// <summary>
    /// The server does not accept <c>associated_data</c> in <c>rewrap</c> (ADR-013), so a key with binding is
    /// rewrapped with a <c>decrypt</c> and <c>encrypt</c> pair.
    /// </summary>
    private async Task<byte[]> RewrapLocallyAsync(
        TransitKey key, ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
    {
        using var response = await DecryptAsync(key, wrappedKey, context, cancellationToken).ConfigureAwait(false);
        using var request = CreateReencryptRequest(response, GetBinding(key, context.Binding).Span);
        return await EncryptAsync(key, request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The data key never leaves the KMS.</summary>
    private async Task<byte[]> RewrapOnServerAsync(
        TransitKey key, ReadOnlyMemory<byte> wrappedKey, CancellationToken cancellationToken)
    {
        CheckWrappedKey(wrappedKey.Span);
        using var request = TransitJson.CreateCiphertextRequest(wrappedKey.Span, default);
        using var response = await _client.SendAsync("rewrap", key.Name, request, batchSize: null, cancellationToken).ConfigureAwait(false);
        return TransitJson.ReadCiphertext(response.Span);
    }

    private async Task<byte[]> EncryptAsync(TransitKey key, SensitiveBytes request, CancellationToken cancellationToken)
    {
        using var response = await _client.SendAsync("encrypt", key.Name, request, batchSize: null, cancellationToken).ConfigureAwait(false);
        return TransitJson.ReadCiphertext(response.Span);
    }

    private async Task<SensitiveBytes> DecryptAsync(
        TransitKey key, ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
    {
        CheckWrappedKey(wrappedKey.Span);
        using var request = TransitJson.CreateCiphertextRequest(wrappedKey.Span, GetBinding(key, context.Binding).Span);
        return await _client.SendAsync("decrypt", key.Name, request, batchSize: null, cancellationToken).ConfigureAwait(false);
    }

    private sealed class RequestState(ReadOnlyMemory<byte> binding)
    {
        public ReadOnlyMemory<byte> Binding => binding;

        public SensitiveBytes? Request { get; set; }
    }
}
