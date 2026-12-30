[Русский](threat-model.ru.md) | **English**

# Threat model

STRIDE analysis of the SDK, made by its developers from the code on 22 December 2026 and extended for 0.2.0. It does not replace an independent
audit. A short version for users is in [security.md](../operations/security.md), materials for an auditor are in
[audit.md](../development/audit.md).

## Assets

| Asset | Where it lives |
|---|---|
| Application data | Process memory; in storage as ciphertext and, if enabled, as a [search index](../operations/search.md) |
| Data key (DEK) | Process memory for one operation; wrapped in the container |
| KMS token and client certificate key | Files and process memory; the token is also in the HTTP header |
| Policy and KMS address | Application configuration |
| Packages on nuget.org | GitHub Actions and the owner's account |

## Trust boundaries

```mermaid
flowchart TB
    user["User input"]
    files["Configuration, token file,<br/>CA file"]
    subgraph process["Application process"]
        direction LR
        code["Application<br/>code"] -->|B1| core["Keyshift<br/>core"] -->|B2| adapter["Provider<br/>adapter"]
    end
    storage[("Storage and backups")]
    kms["KMS over the network<br/>Vault / OpenBao"]
    user --> process
    files -->|B4| process
    process -->|"B3<br/>application records"| storage
    process -->|"B5<br/>adapter requests"| kms
```

B6 is the supply path of the packages: source code → GitHub Actions → nuget.org → application.

| Boundary | Who is on the other side | Trust |
|---|---|---|
| B1. SDK call | Application code | Trusted: it chooses the context and receives the data |
| B2. Adapter | Third-party `IKeyWrappingProvider` | Its answers and exceptions are checked, but it sees the DEK |
| B3. Storage | Anyone who can read or change records | Not trusted |
| B4. Configuration and files | Whoever deploys the application | Trusted. Only format is checked |
| B5. Network and KMS | Anyone on the path; the KMS itself | The network is not trusted. The KMS is trusted with keys, its responses are parsed strictly |
| B6. Supply | Dependencies, CI, package registry | Limited by pinning and release checks |
| B7. Partner | Whoever receives an [export](../operations/exchange.md). It leaves the SDK: `age` encrypts it | Trusted with the exported data. Their key is not trusted until it is confirmed over another channel |

## Threats

Status: **closed** — there is protection and a test; **partial** — the risk is reduced, the rest is described;
**accepted** — the SDK does not protect, the application or the infrastructure must.

### S. Spoofing

| ID | Threat | Protection | Status |
|---|---|---|---|
| S1 | Fake KMS on the network (B5) | HTTPS only, name and chain check, revocation check, own CA. The token is sent only after the handshake. `TlsTests` | Closed |
| S2 | A record made by someone else passes as ours (B3) | A valid record needs `encrypt` permission on the KMS key. **Whoever has it can create a record for any context**: encryption is symmetric, there is no author signature | Accepted, R1 |
| S3 | The application passes another tenant's context (B1) | The SDK limits tenants by policy but does not know who the user is. The EF Core package also compares the tenant with the row, `EntityEncryptorTests` | Accepted |
| S4 | A record names a foreign provider or key (B3) | The pair is compared with the policy before any KMS call, the address comes only from options. `EnvelopeEncryptorTests` | Closed |
| S5 | Someone else's package under a similar name (B6) | Provenance attestation and SBOM. The `Levante.Keyshift` prefix is reserved on nuget.org: others cannot publish new packages under it, and ours carry the reserved prefix mark. A name that only resembles the prefix is still possible | Partial, R8 |
| S6 | A replaced key of the partner, or a file from somebody else that passes as ours (B7) | The sample accepts only the key with the confirmed fingerprint. `age` does not name the sender: a signature or an authenticated channel is needed. `PartnerExportTests` | Partial |

### T. Tampering

| ID | Threat | Protection | Status |
|---|---|---|---|
| T1 | Changing data, nonce, tag or commitment (B3) | AEAD and `key_commitment`; data is returned only after both checks. `EnvelopeEncryptorTests`, `VectorTests` | Closed |
| T2 | Moving a record to another tenant, purpose or object (B3) | The context is in the AAD, in the commitment and, with `ContextBinding`, in the wrapping. Fields have length prefixes, so they cannot flow into each other | Closed |
| T3 | Replacing the wrapped key with one from another record (B3) | The commitment and the tag do not match. `EnvelopeEncryptorTests` | Closed |
| T4 | One container that opens with two keys (B3) | `key_commitment` is checked before decryption | Closed |
| T5 | Returning an old version of the same record (B3) | None: an old container is valid. The revision must be stored separately | Accepted |
| T6 | Two parsers read one container differently (B3) | Strict reader: no duplicates, unknown fields or non-minimal numbers. Fuzzing against `Google.Protobuf` | Closed |
| T7 | The KMS or adapter returns a wrapped key that cannot be unwrapped (B2, B5) | Migration unwraps the new key and compares it with the commitment, the previous record stays intact. `EnvelopeMigratorTests`. On an ordinary write and on a rewrap inside the KMS only size and format are checked | Partial, R2 |
| T8 | Changing the policy, the KMS address or the CA file (B4) | Only registered providers can be used without a restart. After a restart a changed address and CA send every new DEK to another server | Accepted, R3 |
| T9 | An export with a part of the records passes as a complete one (B7) | The sample stops `age` before closing its input and gives the file its name only at the end; the manifest has the number of records. The partner must check the exit code and the manifest. `PartnerExportTests` | Partial |
| T10 | Changing the key version in a record so that the selection before `min_decryption_version` is raised skips it (B3) | The version is marked as unverified, and the migrator does not use it: a full pass sends the record to the KMS and fails on it. `MigrationTests`. Whoever raises the version without a full pass loses the record | Accepted |
| T11 | Moving a search index to another record or removing it (B3) | The index is not authenticated: after a search the application decrypts the record and compares the value, see [search.md](../operations/search.md). A removed index hides the record, nothing protects from that. `SearchIndexTests` | Accepted |

### R. Repudiation

| ID | Threat | Protection | Status |
|---|---|---|---|
| N1 | It is unknown who read a record | The SDK keeps no audit log, and telemetry has no tenant or object on purpose. The KMS audit log shows the token and the key, but not the user. The `request_id` in the SDK span leads to the entry in that log. The application must record the access. `AuditTests` | Accepted, R4 |
| N2 | It is unknown who created a record | See S2 | Accepted, R1 |
| N3 | A policy change goes unnoticed | Log entry and `keyshift.policy.reloads` for both outcomes. `PolicyReloadTests` | Closed |

### I. Information disclosure

| ID | Threat | Protection | Status |
|---|---|---|---|
| I1 | Theft of storage or a backup (B3) | Data cannot be read without the KMS. The length of the data, the provider, the logical key name and, with Transit, the key version are visible | Closed, except for metadata. With a search index see also I12 |
| I2 | Secrets in logs, metrics, spans and error messages | Constant messages without values, no HTTP spans. `TelemetryTests`, `LeakTests` | Closed |
| I3 | The KMS host and port in a log | The SDK message has no address, but the inner .NET exception does, and loggers print it. A third-party adapter may put anything there | Partial, R5 |
| I4 | Keys and data in a memory dump or swap | The DEK is in pinned memory and is zeroed. The garbage collector, HTTP and TLS may leave copies; the token is a string. The string methods clear their UTF-8 copy, but not the string | Partial, R6 |
| I5 | The caller forgets to release `SensitiveBuffer` | None: there is no finalizer, the data stays until garbage collection. `DecryptStringAsync` releases the buffer itself, but its string cannot be cleared | Accepted |
| I6 | A proxy reads the traffic (B5) | The system proxy is used, including from `HTTPS_PROXY`. With HTTPS it sees only the KMS name. **With `AllowInsecureHttp` it sees the token and the DEK** | Partial, R7 |
| I7 | Learning the reason of a refusal from the error (B1) | All authentication failures look the same. The codes for format, policy and KMS differ: do not return them to an external user | Partial |
| I8 | The token or the client certificate key is readable by other users of the host (B4) | The SDK does not check file permissions | Accepted |
| I9 | Exported data is read later or by others (B7) | None after the export: there is no expiry, revocation or link to the tenant and object. The plaintext passes through the memory of `age`, which is not cleared | Accepted |
| I10 | Data of a tenant is readable after its key was deleted (B3, B5) | The SDK keeps no copy of the key or of the data key outside the record, and the role without `create` does not create the key again. `TenantDeletionTests`. A copy of the KMS, a record under a shared key and decrypted data stay readable: [what remains](../operations/tenant-deletion.md#what-remains) | Partial |
| I11 | The application stores plaintext in the envelope column of EF Core (B1) | The model refuses it in `SaveChanges` and in query parameters. Raw SQL and values computed in the database are stopped only by a `CHECK` constraint, which the application adds itself. `EntityTests` | Partial |
| I12 | A search index shows equal values and how often they occur (B3) | Off until the policy has `Indexes`. Tenants and purposes give different indexes. With few variants the frequencies are enough to recognize the values: such fields must not have an index | Accepted |
| I13 | Guessing a value by its search index (B3, B5) | The index key stays in the KMS, so guessing in bulk needs a token with `hmac` and stops when the token is revoked. Whoever has both the database and the token goes through a short list in hours. Without a token, whoever reads the database and can add records through the application checks one value at a time: they save it and look for an equal index. The KMS sees the SHA-256 of the value with its tenant and purpose, enough for its operator to guess too | Accepted |

### D. Denial of service

| ID | Threat | Protection | Status |
|---|---|---|---|
| D1 | A malicious container exhausts memory (B3) | Limits of 16 and 17 MiB, sizes are checked before allocation. `EnvelopeReaderTests`, fuzzing | Closed |
| D2 | Broken containers load the KMS (B3) | Format and policy are checked before the call. A container with a valid route and a random key does cost one call | Partial |
| D3 | A slow or failed KMS holds the application (B5) | One deadline for the queue, attempts and pauses; a concurrency and queue limit; retries are limited, `Retry-After` cannot exceed the deadline. `TransitErrorTests` | Closed |
| D4 | One tenant takes the whole KMS queue | None: the limit is shared by all tenants of a provider. The application must limit each tenant | Accepted |
| D5 | Large KMS response (B5) | At most 64 KiB, for a batch 4 KiB and 1 KiB for each record (up to 132 KiB), no decompression. `TransitErrorTests` | Closed |
| D6 | CRL and OCSP are unreachable (B5) | The connection is refused, this is deliberate. A request takes at most `OperationTimeout` | Accepted |
| D7 | An error in a new policy stops the application (B4) | The previous policy stays in effect. `PolicyReloadTests` | Closed |

### E. Elevation of privilege

| ID | Threat | Protection | Status |
|---|---|---|---|
| E1 | A key name from a container gets into the KMS URL (B3) | The name must be in the policy and in `Keys`; `/`, `.` and `%` are forbidden. `VaultTransitProviderTests` | Closed |
| E2 | The KMS or an interceptor sends the token to another address (B5) | Redirects are off. `TransitErrorTests` | Closed |
| E3 | A certificate makes the host send requests to an internal network (B5) | Issuer certificates are not downloaded; CRL and OCSP are not requested for an untrusted issuer. `TlsTests` | Closed |
| E4 | The token has extra permissions | The application role needs only `encrypt` and `decrypt`, and `hmac` on the key of a search index. `AccessTests` and `SearchIndexTests` check such roles, the SDK does not check a real token | Accepted |
| E5 | A foreign header through the token file (B4) | Only visible ASCII is allowed. `TokenFileTests` | Closed |
| E6 | Malicious code in a release (B6) | Actions pinned by SHA, lock files, minimal permissions, protected `main` and `v*` tags, publication only from a `v*` tag that only the administrator creates, after all checks. There is no separate approval: access to the administrator account is enough to publish | Partial, R8 |

## Residual risks

| ID | Risk | What to do now | What could be done in the SDK |
|---|---|---|---|
| R1 | A holder of `encrypt` creates a record for any context | Give `encrypt` only to writers; use a separate key per tenant (`KeyTemplate`) where tenants must not trust each other | A signature is a new format version |
| R2 | A wrapped key is not verified on an ordinary write and on a rewrap inside the KMS (no `ContextBinding`) | For important data, read the record back before discarding the source; during such a rotation keep the previous record until the new one has been read | Verify there too: one more KMS call per write, and the data key would leave the KMS on a rewrap |
| R3 | Whoever controls the configuration controls the keys | Protect configuration and the CA file like code: review, separate permissions, change log | — |
| R4 | No access audit | Record the user, the object and the time in the application; enable the KMS audit log and connect the two through the trace, see [telemetry.md](../reference/telemetry.md#link-to-the-kms-audit-log). The trace does not replace an access log: it has no user and may be sampled out | An event for the application is a public API change |
| R5 | The KMS address in the inner exception | Consider that logs contain the host and port of the KMS | Do not pass the inner exception, at the cost of diagnostics |
| R6 | Copies of secrets in memory | [Forbid memory dumps](../operations/security.md#forbid-memory-dumps), encrypt swap, use short-lived tokens | Nothing useful for the token, see [ADR-015](decisions/adr-015-token-in-memory.md) |
| R7 | A proxy with `AllowInsecureHttp` | Use this option only on a stand without `HTTP_PROXY` | Turn the proxy off when HTTPS is not used |
| R8 | The project has one maintainer | Before use, verify the package with `gh attestation verify` | A second reviewer for `main` and releases |
| R9 | `Levante.Keyshift.Vault.StrictTls` brings one more TLS implementation: a vulnerability of `BouncyCastle.Cryptography` is not fixed by updates of the system or .NET, and the token and the data key pass through its memory | Install it only if you must require the hybrid group; update it as soon as a new version is out | Drop the package when .NET can choose the groups, see [ADR-017](decisions/adr-017-strict-hybrid-tls.md) |
| R10 | A search index discloses equal values, and with the token they can be guessed; one server under two host names is not detected | Choose the field by the [table](../operations/search.md), keep the token and the database apart, delete old index keys | See [ADR-029](decisions/adr-029-exact-match-search.md) |
