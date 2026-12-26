namespace Levante.Keyshift;

/// <summary>Route written in an envelope. Returned by <see cref="EnvelopeFormat.ReadUnverifiedRoute"/>.</summary>
/// <remarks>
/// The values are not authenticated: whoever can change the record can change them. Use them for counting and diagnostics, not to
/// decide which key is allowed.
/// </remarks>
public readonly record struct EnvelopeRoute
{
    private readonly string? _providerId;
    private readonly string? _keyId;

    internal EnvelopeRoute(string providerId, string keyId, int algorithmId)
    {
        _providerId = providerId;
        _keyId = keyId;
        AlgorithmId = algorithmId;
    }

    /// <summary>Logical name of the KMS provider.</summary>
    public string ProviderId => _providerId ?? string.Empty;

    /// <summary>Logical name of the key. With a key per tenant it contains the tenant identifier.</summary>
    public string KeyId => _keyId ?? string.Empty;

    /// <summary>Algorithm of the data: <see cref="EnvelopeFormat.Aes256Gcm"/> or <see cref="EnvelopeFormat.ChaCha20Poly1305"/>.</summary>
    public int AlgorithmId { get; }

    /// <summary>Returns a constant string: key names must not reach logs by accident.</summary>
    public override string ToString() => nameof(EnvelopeRoute);
}
