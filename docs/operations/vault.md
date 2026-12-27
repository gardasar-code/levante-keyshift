[Русский](vault.ru.md) | **English**

# Vault and OpenBao setup

Tested with HashiCorp Vault 2.2.3 and OpenBao 2.7.4.

## Key

```bash
vault secrets enable transit
vault write transit/keys/profile type=aes256-gcm96 exportable=false allow_plaintext_backup=false
```

## Permissions

The application needs only two operations on its own key:

```hcl
path "transit/encrypt/profile" { capabilities = ["update"] }
path "transit/decrypt/profile" { capabilities = ["update"] }
```

Do not grant `create`: with it, `encrypt` silently creates a key if the name has a typo.
With a key per tenant, it also creates a new key for a [deleted tenant](tenant-deletion.md).

A [search index](search.md) (since 0.2.0) needs its own key of type `hmac` and `update` on `transit/hmac/<key>`.

The migration job runs under a separate role with `EnableRewrap = true`. Its permissions depend on `ContextBinding`:

| Binding | Migration role permissions | How the wrapping is updated |
|---|---|---|
| `true` | `encrypt` and `decrypt` | The data key is briefly exposed in the job's memory |
| `false` | `rewrap` | On the server; the data key never leaves it |

This is for rotation of the same key. If one provider has keys both with and without binding, the role also needs `decrypt` on the
keys without binding. To move records to another key, grant `decrypt` on the old key, `encrypt` and `decrypt` on the new one:
the SDK verifies the new wrapping before returning the result.

Server-side `rewrap` does not accept `associated_data`, so it is impossible for keys with binding
([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.md)).

## Token

The SDK does not log in. Vault Agent writes the token to a file; the SDK reads it and picks up a replacement without a restart. The file must be
accessible only to the application user. Replace it atomically, via rename: the Agent file sink does exactly that.

Example Agent with AppRole. The Aspire test environment is configured the same way; HashiCorp Vault and OpenBao were tested on it:

```hcl
vault {
  address = "https://vault.example.invalid:8200"
  ca_cert = "/etc/vault-agent/ca.crt"
}

auto_auth {
  method "approle" {
    config = {
      role_id_file_path   = "/etc/vault-agent/role-id"
      secret_id_file_path = "/etc/vault-agent/secret-id"
    }
  }

  sink "file" {
    config = {
      path = "/vault/secrets/token"
      mode = 0640
    }
  }
}
```

When the token expires, Agent logs in again and writes a new token. The SDK checks the file every
`TokenRefreshInterval`, and after a 403 response re-reads it immediately, so an operation that coincides with a token change is not
lost.

An example for Kubernetes, with Agent as a sidecar: [Kubernetes with Vault Agent](kubernetes.md).

## TLS

The address is accepted only with `https`. A custom CA is set in `CaCertificateFile`: trust is then built only
on it, and the system store is not used. The connection is rejected before the token is sent if the certificate was issued by another
CA, has expired or was issued for a different name.

The server must send its intermediate certificates, or they must be in the trusted store: the SDK never downloads them. Otherwise
whoever intercepts the connection could make the application host send a request to an address from their certificate.

Revocation is checked by default, with and without `CaCertificateFile`. The connection is refused with `ProviderUnavailable`
both when a certificate is revoked and when its status cannot be determined: the CA publishes neither CRL nor OCSP, or they are
unreachable from the application host. CRL and OCSP usually need outgoing HTTP. If your CA does not publish them, turn the check
off explicitly:

```json
{ "CertificateRevocationMode": "NoCheck" }
```

A revoked certificate is then accepted until it expires, so issue short-lived ones. On macOS .NET checks revocation only through
OCSP: a certificate that has only a CRL is refused there. In our tests macOS asked the OCSP servers of public CAs, but not the one of
a private test CA, so a certificate of such a CA was refused too.

### Client certificate

If the server requires one (`tls_require_and_verify_client_cert`), set both files. Vault Agent and cert-manager write them in this
form:

```json
{
  "ClientCertificateFile": "/run/tls/tls.crt",
  "ClientCertificateKeyFile": "/run/tls/tls.key"
}
```

- The certificate file may also contain intermediates; they are sent to the server.
- The key must not be encrypted. Make it readable only by the application user.
- The files are checked once per `TokenRefreshInterval`. After a change new requests use new connections, and running ones finish on
  the old ones. If the new files are missing or do not match each other, the previous pair stays in use: watch the expiry date and
  the [`keyshift.vault.reloads`](../reference/telemetry.md) metric.
- The certificate only opens the connection. The token is still required: the SDK does not log in with the certificate.

### Post-quantum key exchange

By default the SDK does not choose the key exchange group and does not see which one was agreed: .NET has no API for this. The group
depends on the platform and the server. If either side lacks the hybrid group `X25519MLKEM768`, the connection silently uses an
ordinary one.

Measured on 23 December 2026 with the Transit adapter. The server is OpenSSL 3.5.5 that offers `X25519MLKEM768`, `X25519` and
`P-256`; the group is taken from the server:

| Where the application runs | TLS | Group |
|---|---|---|
| `dotnet/aspnet:11.0`, .NET 11.0.1, Ubuntu 26.04, OpenSSL 3.5.5 | 1.3 | `X25519MLKEM768` |
| `dotnet/aspnet:10.0-resolute`, .NET 10.0.16, Ubuntu 26.04, OpenSSL 3.5.5 | 1.3 | `X25519MLKEM768` |
| `dotnet/aspnet:10.0`, .NET 10.0.15, Ubuntu 24.04, OpenSSL 3.0.13 | 1.3 | `X25519` |
| macOS 27.2.1, .NET 10.0.16 and 11.0.1 | 1.2 | `P-256` |

Windows was not measured. HashiCorp Vault 2.2.2 and OpenBao 2.7.4 with default TLS settings agreed on `X25519MLKEM768` when the
client offered it, and on `X25519` when it did not. So they support the hybrid group but do not require it.

To see the group, run this in the application image. It needs OpenSSL 3.5 or later and shows the choice of OpenSSL with the same
settings, not of the application itself:

```bash
openssl s_client -connect vault.example.invalid:8200 -brief < /dev/null
# Negotiated TLS1.3 group: X25519MLKEM768
```

#### Requiring the group on Linux

This way the platform requires the group. Put this into a file, for example `/etc/keyshift/openssl.cnf`, and set
`OPENSSL_CONF=/etc/keyshift/openssl.cnf` for the application process:

```ini
config_diagnostics = 1
openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = tls_sect

[tls_sect]
Groups = X25519MLKEM768
```

Then a server without the group is refused with `ProviderUnavailable` before the token is sent. Checked with the images on Ubuntu
26.04 from the table. The limits:

- OpenSSL 3.5 or later is needed. On OpenSSL 3.0.13 the same file changed nothing: the connection used `X25519` without an error.
- A wrong path in `OPENSSL_CONF` is ignored without an error, and the group is not required. A mistake in the group name is ignored
  too if `config_diagnostics = 1` is missing. With it, .NET 11 refuses every connection and .NET 10 crashes at the first one.
- So check the result: point the application at a test server without the group and make sure that it is refused.
- The setting applies to every TLS connection of the process, both outgoing and incoming: databases, other services, its own
  HTTPS endpoint. Each peer must support the group.
  For one provider see [below](#requiring-the-group-for-one-provider).
- The file is used instead of the system `openssl.cnf`. If your image changes the system file, copy those settings.
- If TLS ends at a proxy or a load balancer, the group is agreed separately on each leg. Check the leg from the proxy to the KMS too.

#### Requiring the group for one provider

**Experimental, since `0.1.0-preview.5`:** the package `Levante.Keyshift.Vault.StrictTls`, in the same version as `Levante.Keyshift.Vault`
([ADR-017](../architecture/decisions/adr-017-strict-hybrid-tls.md)). It replaces the TLS of one provider with
`BouncyCastle.Cryptography`. The TLS mode is the last argument of the registration:

```csharp
#pragma warning disable LKS9001 // The API is experimental.
services.AddKeyshiftVaultTransit("vault-a", options => { /* as usual */ }, VaultTlsMode.RequireX25519MLKEM768);
```

The connection uses TLS 1.3 with `X25519MLKEM768` or does not open. A server without the group is refused with
`ProviderUnavailable` before the token is sent, and the attempt is not repeated. There is no fallback. Other providers and other
connections of the process do not change. `VaultTlsMode.SystemDefault` is the usual TLS of the platform.

The options and the checks of the server stay the same: CA file or system trust, host name, purpose, revocation, client
certificate and replacement of its files. The differences:

- **Only HTTPS.** With `AllowInsecureHttp = true` the provider reports `LKS5421` and does not start.
- **The system proxy is not used.** The application must reach the server directly.
- **HTTP/1.1 only.** Parallel requests open up to `MaxConcurrency` connections instead of one HTTP/2 connection.
- **Certificates with ECDSA or RSA keys only.** This applies to the server and the client.
- **The server certificate must allow signatures.** An RSA certificate whose key usage has only `keyEncipherment` is refused: TLS
  1.3 needs `digitalSignature`. Without the key usage extension the certificate is accepted.
- **OCSP stapling is not used.** On Linux .NET accepts a revocation status that the server sends itself. In this mode the
  application must reach the CRL or OCSP address of the CA, otherwise the connection is refused.
- **A slow CRL or OCSP server holds a thread.** When the operation is canceled or its time is over, the connection to the KMS closes at
  once, but .NET cannot interrupt the download: the thread waits until the download ends or its own timeout passes.
- **Metrics and traces of `System.Net.Http` show the host with the suffix `.invalid`** and the scheme `http`. This is an address
  inside the process: such a name does not resolve, so a request cannot leave past the TLS. The server receives the real host name.
- **One more TLS implementation.** Its updates are separate from the updates of the system. The token and the data key also pass
  through its memory, which is not cleared.

Where it is checked, on 24 December 2026, with .NET 10.0.16 and 11.0.1:

| Platform | Result |
|---|---|
| Ubuntu 26.04 in a container, x64 and arm64 (CI), OpenSSL 3.5.5 | All tests of the package pass, also with OpenSSL as the server |
| Ubuntu 24.04, arm64 (CI), OpenSSL 3.0 | The tests pass except those that need OpenSSL 3.5 as the server or a CA added to the system trust |
| Windows Server 2025, x64 (CI) | The tests pass except OpenSSL as the server and a CA added to the system trust; an internationalised name is checked on .NET 11 only |
| macOS 27.2.1, arm64 | The tests pass except those that macOS cannot run: a valid certificate with a CRL, a CRL server that does not answer, the OCSP server of a test CA, a CA added to the system trust, OpenSSL as the server. Revocation is checked with sites of two public CAs: a valid certificate is accepted, a revoked one is refused as revoked |
| macOS 15, x64 (CI) | The same as on arm64; an internationalised name is checked on .NET 11 only |
| Other systems | **Not verified** |

HashiCorp Vault 2.2.3 and OpenBao 2.7.4 accept the connection, also with a client certificate.

The metric `keyshift.vault.tls.info` shows the mode and the negotiated group ([Telemetry](../reference/telemetry.md)).

What this protects and what it does not is described in [Security](security.md#post-quantum-status).

## Namespaces

`Namespace` is passed in the `X-Vault-Namespace` header. A nested namespace is specified by its full path, for example
`team-a/payments`; a trailing `/` is allowed. The key and the token must belong to this namespace: without the header, a key from the
namespace is unavailable (`KeyUnavailable`). Tested on OpenBao. In HashiCorp Vault, namespaces exist only in Enterprise,
where the SDK has not been tested.

Each registered provider has its own HTTP connections, token and TLS trust.
