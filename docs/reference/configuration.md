[Русский](configuration.ru.md) | **English**

# Configuration

## `Keyshift` section

Applied without a restart. An error at startup stops the host; an error on reload keeps the previous policy.
An unknown name, an empty value, `null` or a value in place of a section is also an error (`LKS5217`): a mistake in `Tenants` must not
open a policy to every tenant. If `Tenants` is present, it must have `Mode`. **A policy without `Tenants` admits every
tenant.** Do not put settings of your own into this section.

| Setting | Default | Meaning |
|---|---|---|
| `Providers:{id}:Mode` | `ReadWrite` | `ReadOnly` forbids using the provider as a write route |
| `Policies:n:Purpose` | — | Data purpose, one per policy |
| `Policies:n:Write` | — | The single write route. It can always be read as well |
| `Policies:n:Read` | empty | Additional read routes |
| `Policies:n:MaxPlaintextSize` | 16 MiB | Maximum data size on write, 0–16 MiB |
| `Policies:n:Indexes` | empty | Experimental, since 0.2.0. `Name`, `ProviderId` and `KeyId` of each [search index](../operations/search.md) |
| `Policies:n:Tenants:Mode` | `Any` | `List` — only `Allowed`, `KeyTemplate` — a separate key per tenant |

A route is a `ProviderId`, `KeyId` and `AlgorithmId`: 1 is AES-256-GCM (default), 2 is ChaCha20-Poly1305. It is compared as a whole: two
allowed routes do not allow combining the provider of one with the key of the other. When the second cipher is useful is described in
[Two layers with different ciphers](../operations/two-ciphers.md).

In `KeyTemplate` mode, write `KeyId` as `profile-{tenant}`. The marker is replaced with the 32 hexadecimal digits of the TenantId. It cannot come first: a name must start with a letter.

> **Do not change the write route until the old one has been added to `Read`.** Otherwise existing records will no longer be readable.

A route whose `KeyId` is not in `Keys` of the Transit adapter is a policy error (`LKS5219`), both in `Write` and in `Read`.
For a template it is enough that at least one tenant has a key. The KMS is not called, so the check does not prove that the
key exists on the server or that the token has access to it.

The key of a search index follows stricter rules: no route and no other index may use it (`LKS5223`), not even under
another name or through another provider of the same server (`LKS5224`), and in `KeyTemplate` mode it must contain
`{tenant}` (`LKS5222`). The mode of the provider does not matter: an index does not wrap data keys.

## Transit adapter

The same mistakes are an error at startup (`LKS5422`) if the section is passed to `AddKeyshiftVaultTransit` as `IConfiguration`. If you
fill `VaultTransitOptions` in code, your code checks the names.

Read once at startup. Only the contents of the token and client certificate files can change at runtime. If new
files cannot be loaded, the previous ones stay in use and [`keyshift.vault.reloads`](telemetry.md) grows.

| Setting | Default | Allowed | Meaning |
|---|---|---|---|
| `Address` | — | An absolute address without a path, query or credentials | Server address without a path. HTTPS is required |
| `Mount` | `transit` | Letters, digits, `_` and `-`; parts are separated by `/` | Mount path |
| `Namespace` | none | The same as `Mount` | `X-Vault-Namespace` header |
| `TokenFile` | — | Not empty | File containing the token |
| `TokenRefreshInterval` | 10 s | 0–1 h | How often the token and client certificate files are checked. After a 403 the token is read immediately |
| `CaCertificateFile` | none | A PEM file with at least one certificate | PEM root certificates instead of the system ones |
| `CertificateRevocationMode` | `Online` | `Online`, `Offline`, `NoCheck` | Server certificate revocation check. An unknown status refuses the connection. `NoCheck` is for a CA without CRL and OCSP |
| `ClientCertificateFile` | none | Only together with the key, only with HTTPS | PEM certificate presented to the server (mTLS), with its intermediates |
| `ClientCertificateKeyFile` | none | Only together with the certificate | PEM file with its unencrypted private key |
| `AllowInsecureHttp` | `false` | `true`, `false` | HTTP without TLS, for test environments only |
| `EnableRewrap` | `false` | `true`, `false` | Updating wrappings after rotation. For the migration job only |
| `Keys:n:KeyId` | — | `[a-z][a-z0-9-]{0,62}` after `{tenant}` is replaced, unique | Logical name from the policy |
| `Keys:n:TransitKeyName` | — | Up to 128 letters, digits, `_`, `.` and `-`; the first is not `.` or `-`, no `..`. `{tenant}` is in both names or in neither | Transit key name |
| `Keys:n:ContextBinding` | `true` | `true`, `false` | Pass the context in `associated_data` |
| `OperationTimeout` | 5 s | Above 0, up to 5 min | Overall deadline of one request to Transit: queue, attempts and delays |
| `MaxRetries` | 2 | 0–10 | Retries after 429, 502, 503, 504 and connection failures |
| `RetryBaseDelay` | 100 ms | 0–1 min | Base of the exponential delay with jitter |
| `MaxConcurrency` | 64 | From 1 | Concurrent operations |
| `MaxQueueLength` | 256 | From 0 | Queue beyond that; after it, rejection with `LKS4001` |

A value outside the allowed range stops the host at startup: `LKS5407` for the time settings, `LKS5408` for `MaxRetries`, `MaxConcurrency`
and `MaxQueueLength`. At least one entry in `Keys` is required.

`OperationTimeout` limits one request, not a whole SDK call. Updating the wrapping of a key with `ContextBinding` takes two requests,
`decrypt` and `encrypt`, and each has its own deadline and its own place in the queue: with the default, such a rotation can take up
to 10 s. To limit the whole call, pass a `CancellationToken` with a deadline.

If the server accepts a connection but does not answer the TLS handshake, other operations wait for it too. The adapter gives the
connection up after `OperationTimeout`, or 0.1 s earlier from 5 s on, and opens a new one. If `OperationTimeout` is above 5 s and the connection was
opened later than the operation started, for example on a retry, .NET may keep it for up to 5 s more. In 0.1.0 this happened with the default 5 s too.

An entry in `Keys` with an exact name takes priority over a template that also matches it, in any order. Two templates that can
match the same name are an error (`LKS5420`): `p-{tenant}a` and `p-a{tenant}` both match `p-` followed by 33 letters `a`.

> **`ContextBinding` must not be changed for a key that has already been used to write data.** Create a new `KeyId` and run a migration.

## Native AOT

`AddKeyshift(section)` and `AddKeyshiftVaultTransit(id, section)` work in an application published with Native AOT, without extra
settings. [What is checked](../development/acceptance.md#native-aot). `Levante.Keyshift.Vault.StrictTls` and `Levante.Keyshift.EntityFrameworkCore`
do not declare AOT compatibility.
