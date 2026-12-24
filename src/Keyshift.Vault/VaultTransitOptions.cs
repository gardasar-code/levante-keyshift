using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Vault;

/// <summary>
/// Connection to a single Transit server. Read once at startup, except for the contents of the token and client certificate files.
/// </summary>
public sealed class VaultTransitOptions
{
    /// <summary>Server address without a path, for example <c>https://vault.example.invalid:8200</c>.</summary>
    public Uri? Address { get; set; }

    /// <summary>Transit mount path.</summary>
    public string Mount { get; set; } = "transit";

    /// <summary>Optional namespace, sent in <c>X-Vault-Namespace</c>.</summary>
    public string? Namespace { get; set; }

    /// <summary>Token file managed by Vault Agent.</summary>
    public string TokenFile { get; set; } = string.Empty;

    /// <summary>
    /// How often to check the token and client certificate files for changes. After a 403 response the token is reread at once.
    /// </summary>
    public TimeSpan TokenRefreshInterval { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// PEM file with root certificates. If set, the system store is not used. The server must send its intermediate
    /// certificates: they are never downloaded.
    /// </summary>
    public string? CaCertificateFile { get; set; }

    /// <summary>
    /// How to check that the server certificate and its intermediates are not revoked. By default the connection is
    /// refused both for a revoked certificate and when the status cannot be determined, for example because the CA
    /// publishes neither CRL nor OCSP. For such a CA set <see cref="X509RevocationMode.NoCheck"/> explicitly.
    /// </summary>
    public X509RevocationMode CertificateRevocationMode { get; set; } = X509RevocationMode.Online;

    /// <summary>
    /// PEM file with the certificate the SDK presents to the server (mTLS), followed by its intermediates if any. Set together
    /// with <see cref="ClientCertificateKeyFile"/>. The files are picked up again after a change, without a restart.
    /// </summary>
    public string? ClientCertificateFile { get; set; }

    /// <summary>
    /// PEM file with the unencrypted private key of <see cref="ClientCertificateFile"/>. It must be readable only by the
    /// application user.
    /// </summary>
    public string? ClientCertificateKeyFile { get; set; }

    /// <summary>Allows HTTP without TLS. Only for an isolated test environment.</summary>
    public bool AllowInsecureHttp { get; set; }

    /// <summary>
    /// Allows rewrapping after key rotation. Enable it only for the migration role: the application does not need
    /// this permission.
    /// </summary>
    public bool EnableRewrap { get; set; }

    /// <summary>Mapping of logical names to Transit keys. A key outside the list is unavailable.</summary>
    public IList<VaultTransitKeyOptions> Keys { get; } = [];

    /// <summary>
    /// Deadline of one Transit operation: the queue, all attempts and the delays between them. Rewrapping a key with
    /// <see cref="VaultTransitKeyOptions.ContextBinding"/> takes two operations, <c>decrypt</c> and <c>encrypt</c>.
    /// </summary>
    public TimeSpan OperationTimeout { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>Number of retries after 429, 502, 503, 504 and a connection failure.</summary>
    public int MaxRetries { get; set; } = 2;

    /// <summary>Base of the exponential delay between attempts. Full jitter is applied to the delay.</summary>
    public TimeSpan RetryBaseDelay { get; set; } = TimeSpan.FromMilliseconds(100);

    /// <summary>Maximum number of concurrent operations.</summary>
    public int MaxConcurrency { get; set; } = 64;

    /// <summary>Queue length beyond <see cref="MaxConcurrency"/>. When full, operations are rejected at once.</summary>
    public int MaxQueueLength { get; set; } = 256;
}

/// <summary>Mapping of a logical name to a Transit key.</summary>
public sealed class VaultTransitKeyOptions
{
    /// <summary>Logical name from the policy. May contain <c>{tenant}</c>.</summary>
    public string KeyId { get; set; } = string.Empty;

    /// <summary>Transit key name. Contains <c>{tenant}</c> exactly when <see cref="KeyId"/> does.</summary>
    public string TransitKeyName { get; set; } = string.Empty;

    /// <summary>
    /// Send the context binding in <c>associated_data</c>. Must not be changed for a key that already has data written:
    /// create a new <see cref="KeyId"/> and migrate.
    /// </summary>
    public bool ContextBinding { get; set; } = true;
}
