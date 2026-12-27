namespace Levante.Keyshift;

/// <summary>SDK options. The configuration section is usually named <c>Keyshift</c>.</summary>
public sealed class KeyshiftOptions
{
    /// <summary>Provider modes by their <c>ProviderId</c>. A provider not listed here is read-write.</summary>
    public IDictionary<string, ProviderModeOptions> Providers { get; } =
        new Dictionary<string, ProviderModeOptions>(StringComparer.Ordinal);

    /// <summary>Policies, at most one per <see cref="PolicyOptions.Purpose"/>.</summary>
    public IList<PolicyOptions> Policies { get; } = [];
}

/// <summary>Provider mode.</summary>
public sealed class ProviderModeOptions
{
    /// <summary>Second line of defense: a write route to a read-only provider is treated as a configuration error.</summary>
    public ProviderMode Mode { get; set; } = ProviderMode.ReadWrite;
}

/// <summary>Provider usage mode.</summary>
public enum ProviderMode
{
    /// <summary>Read and write.</summary>
    ReadWrite = 0,

    /// <summary>Read previously written data only.</summary>
    ReadOnly = 1,
}

/// <summary>Policy for a single data purpose.</summary>
public sealed class PolicyOptions
{
    /// <summary>Purpose. Compared with <see cref="EncryptionContext.Purpose"/> byte by byte.</summary>
    public string Purpose { get; set; } = string.Empty;

    /// <summary>Allowed tenants.</summary>
    public TenantOptions Tenants { get; set; } = new();

    /// <summary>Maximum plaintext length on write. At most <see cref="EnvelopeFormat.MaxPlaintextSize"/>.</summary>
    public int MaxPlaintextSize { get; set; } = EnvelopeFormat.MaxPlaintextSize;

    /// <summary>The only write route. Reading through it is always allowed.</summary>
    public RouteOptions? Write { get; set; }

    /// <summary>Additional read routes.</summary>
    public IList<RouteOptions> Read { get; } = [];

    /// <summary>
    /// Indexes for exact search, experimental. There are none by default. Two are needed only while an index key is being replaced.
    /// </summary>
    /// <remarks>
    /// Without <c>[Experimental]</c>: the configuration binding generator reads every property, so an application that binds these
    /// options itself would no longer compile, even without indexes. The API that uses an index is marked.
    /// </remarks>
    public IList<SearchIndexOptions> Indexes { get; } = [];
}

/// <summary>Index for exact search on the data of a policy. Experimental, like the API that uses it.</summary>
public sealed class SearchIndexOptions
{
    /// <summary>Name of the index, <c>[a-z][a-z0-9-]{0,62}</c>, unique in the policy. For example <c>v1</c>.</summary>
    public string Name { get; set; } = string.Empty;

    /// <summary>Name of a registered provider. It may be in <see cref="ProviderMode.ReadOnly"/> mode.</summary>
    public string ProviderId { get; set; } = string.Empty;

    /// <summary>
    /// Logical name of the index key. No other index and no route may use this key. In <see cref="TenantMode.KeyTemplate"/> mode it must
    /// contain <c>{tenant}</c>. Do not change it under the same <see cref="Name"/>: stored indexes would no longer be found, without an error.
    /// A new key needs a new name and a new column.
    /// </summary>
    public string KeyId { get; set; } = string.Empty;
}

/// <summary>Tenant admission rule.</summary>
public sealed class TenantOptions
{
    /// <summary>Mode.</summary>
    public TenantMode Mode { get; set; } = TenantMode.Any;

    /// <summary>Allowed tenants for <see cref="TenantMode.List"/>.</summary>
    public IList<Guid> Allowed { get; } = [];
}

/// <summary>Tenant admission mode.</summary>
public enum TenantMode
{
    /// <summary>Any tenant, shared key.</summary>
    Any = 0,

    /// <summary>Only the listed tenants, shared key.</summary>
    List = 1,

    /// <summary>Any tenant, separate key: the write <see cref="RouteOptions.KeyId"/> contains <c>{tenant}</c>.</summary>
    KeyTemplate = 2,
}

/// <summary>Route to a key. Compared with the envelope as a whole.</summary>
public sealed class RouteOptions
{
    /// <summary>Name of a registered provider.</summary>
    public string ProviderId { get; set; } = string.Empty;

    /// <summary>
    /// Logical key name. The <c>{tenant}</c> marker is replaced with the TenantId as 32 hexadecimal digits.
    /// </summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>
    /// Data algorithm: <see cref="EnvelopeFormat.Aes256Gcm"/> or <see cref="EnvelopeFormat.ChaCha20Poly1305"/>. The wrapping of
    /// the data key depends on the KMS key, not on this value.
    /// </summary>
    public int AlgorithmId { get; set; } = EnvelopeFormat.Aes256Gcm;
}
