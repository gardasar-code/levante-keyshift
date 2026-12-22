using System.Diagnostics.Metrics;
using System.Security.Cryptography;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Vault;

/// <summary>Key provider on HashiCorp Vault or OpenBao Transit.</summary>
internal sealed class VaultTransitProvider : IKeyWrappingProvider, IKeyRouteValidator, IDisposable
{
    private readonly TransitKeyMap _keys;
    private readonly VaultTelemetry _telemetry;
    private readonly TransitClient _client;

    /// <exception cref="OptionsValidationException">The options are invalid.</exception>
    public VaultTransitProvider(
        string providerId, VaultTransitOptions options, IMeterFactory? meterFactory, TimeProvider timeProvider)
    {
        if (VaultTransitOptionsValidator.Validate(options) is { Count: > 0 } errors)
        {
            throw new OptionsValidationException(providerId, typeof(VaultTransitOptions), errors);
        }

        ProviderId = providerId;
        Capabilities = (options.EnableRewrap ? ProviderCapabilities.Rewrap : ProviderCapabilities.None)
            | (options.Keys.Any(static x => x.ContextBinding) ? ProviderCapabilities.ContextBinding : ProviderCapabilities.None);
        _keys = new TransitKeyMap(options.Keys);
        _telemetry = new VaultTelemetry(providerId, meterFactory);
        _client = new TransitClient(options, _telemetry, timeProvider);
    }

    public string ProviderId { get; }

    public ProviderCapabilities Capabilities { get; }

    public bool CanServe(string keyId) => _keys.Contains(keyId);

    public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(dataKey);
        var key = _keys.Get(context.KeyId);
        using var request = CreateEncryptRequest(dataKey, GetBinding(key, context));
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
        ImportPlaintext(response, destination);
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

    public void Dispose()
    {
        _client.Dispose();
        _telemetry.Dispose();
    }

    private static ReadOnlyMemory<byte> GetBinding(TransitKey key, WrapContext context) =>
        !key.ContextBinding
            ? default
            : context.Binding.IsEmpty
                ? throw new ArgumentException("LKS5415: no context was passed for a key with binding.", nameof(context))
                : context.Binding;

    private static SensitiveBytes CreateEncryptRequest(SecretKey dataKey, ReadOnlyMemory<byte> binding)
    {
        var state = new RequestState(binding);
        dataKey.Read(state, static (bytes, x) => x.Request = TransitJson.CreateEncryptRequest(bytes, x.Binding.Span));
        return state.Request!;
    }

    private static void ImportPlaintext(SensitiveBytes response, SecretKey destination)
    {
        Span<byte> dataKey = stackalloc byte[TransitJson.DataKeySize];
        try
        {
            TransitJson.ReadPlaintext(response.Span, dataKey);
            destination.Import(dataKey);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(dataKey);
        }
    }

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
            throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "the wrapped key does not look like a Transit ciphertext.");
        }
    }

    /// <summary>
    /// The server does not accept <c>associated_data</c> in <c>rewrap</c> (ADR-013), so a key with binding is
    /// rewrapped with a <c>decrypt</c> and <c>encrypt</c> pair.
    /// </summary>
    private async Task<byte[]> RewrapLocallyAsync(
        TransitKey key, ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
    {
        using var response = await DecryptAsync(key, wrappedKey, context, cancellationToken).ConfigureAwait(false);
        using var request = CreateReencryptRequest(response, GetBinding(key, context).Span);
        return await EncryptAsync(key, request, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The data key never leaves the KMS.</summary>
    private async Task<byte[]> RewrapOnServerAsync(
        TransitKey key, ReadOnlyMemory<byte> wrappedKey, CancellationToken cancellationToken)
    {
        CheckWrappedKey(wrappedKey.Span);
        using var request = TransitJson.CreateCiphertextRequest(wrappedKey.Span, default);
        using var response = await _client.SendAsync("rewrap", key.Name, request, cancellationToken).ConfigureAwait(false);
        return TransitJson.ReadCiphertext(response.Span);
    }

    private async Task<byte[]> EncryptAsync(TransitKey key, SensitiveBytes request, CancellationToken cancellationToken)
    {
        using var response = await _client.SendAsync("encrypt", key.Name, request, cancellationToken).ConfigureAwait(false);
        return TransitJson.ReadCiphertext(response.Span);
    }

    private async Task<SensitiveBytes> DecryptAsync(
        TransitKey key, ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken)
    {
        CheckWrappedKey(wrappedKey.Span);
        using var request = TransitJson.CreateCiphertextRequest(wrappedKey.Span, GetBinding(key, context).Span);
        return await _client.SendAsync("decrypt", key.Name, request, cancellationToken).ConfigureAwait(false);
    }

    private sealed class RequestState(ReadOnlyMemory<byte> binding)
    {
        public ReadOnlyMemory<byte> Binding => binding;

        public SensitiveBytes? Request { get; set; }
    }
}
