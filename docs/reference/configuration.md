[Русский](configuration.ru.md) | **English**

# Configuration

## `Keyshift` section

Applied without a restart. An error at startup stops the host; an error on reload keeps the previous policy.

| Setting | Default | Meaning |
|---|---|---|
| `Providers:{id}:Mode` | `ReadWrite` | `ReadOnly` forbids using the provider as a write route |
| `Policies:n:Purpose` | — | Data purpose, one per policy |
| `Policies:n:Write` | — | The single write route. It can always be read as well |
| `Policies:n:Read` | empty | Additional read routes |
| `Policies:n:MaxPlaintextSize` | 16 MiB | Maximum data size on write |
| `Policies:n:Tenants:Mode` | `Any` | `List` — only `Allowed`, `KeyTemplate` — a separate key per tenant |

A route is a `ProviderId`, `KeyId` and `AlgorithmId`: 1 is AES-256-GCM (default), 2 is ChaCha20-Poly1305. It is compared as a whole: two
allowed routes do not allow combining the provider of one with the key of the other. When the second cipher is useful is described in
[Two layers with different ciphers](../operations/two-ciphers.md).

In `KeyTemplate` mode, write `KeyId` as `profile-{tenant}`. The marker is replaced with the 32 hexadecimal digits of the TenantId. It cannot come first: a name must start with a letter.

> **Do not change the write route until the old one has been added to `Read`.** Otherwise existing records will no longer be readable.

A route whose `KeyId` is not in `Keys` of the Transit adapter is a policy error (`LKS5219`), both in `Write` and in `Read`.
For a template it is enough that at least one tenant has a key. The KMS is not called, so the check does not prove that the
key exists on the server or that the token has access to it.

## Transit adapter

Read once at startup. Only the contents of the token and client certificate files can change at runtime. If new
files cannot be loaded, the previous ones stay in use and [`keyshift.vault.reloads`](telemetry.md) grows.

| Setting | Default | Meaning |
|---|---|---|
| `Address` | — | Server address without a path. HTTPS is required |
| `Mount` | `transit` | Mount path |
| `Namespace` | none | `X-Vault-Namespace` header |
| `TokenFile` | — | File containing the token |
| `TokenRefreshInterval` | 10 s | How often the token and client certificate files are checked. After a 403 the token is read immediately |
| `CaCertificateFile` | none | PEM root certificates instead of the system ones |
| `CertificateRevocationMode` | `Online` | Server certificate revocation check. An unknown status refuses the connection. `NoCheck` is for a CA without CRL and OCSP |
| `ClientCertificateFile` | none | PEM certificate presented to the server (mTLS), with its intermediates |
| `ClientCertificateKeyFile` | none | PEM file with its unencrypted private key |
| `AllowInsecureHttp` | `false` | HTTP without TLS, for test environments only |
| `EnableRewrap` | `false` | Updating wrappings after rotation. For the migration job only |
| `Keys:n:KeyId` | — | Logical name from the policy |
| `Keys:n:TransitKeyName` | — | Transit key name |
| `Keys:n:ContextBinding` | `true` | Pass the context in `associated_data` |
| `OperationTimeout` | 5 s | Overall deadline: queue, attempts and delays |
| `MaxRetries` | 2 | Retries after 429, 502, 503, 504 and connection failures |
| `RetryBaseDelay` | 100 ms | Base of the exponential delay with jitter |
| `MaxConcurrency` | 64 | Concurrent operations |
| `MaxQueueLength` | 256 | Queue beyond that; after it, rejection with `LKS4001` |

An entry in `Keys` with an exact name takes priority over a template that also matches it, in any order. Two templates that can
match the same name are an error (`LKS5420`): `p-{tenant}a` and `p-a{tenant}` both match `p-` followed by 33 letters `a`.

> **`ContextBinding` must not be changed for a key that has already been used to write data.** Create a new `KeyId` and run a migration.
