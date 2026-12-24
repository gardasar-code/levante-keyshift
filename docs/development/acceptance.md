[Русский](acceptance.ru.md) | **English**

# Acceptance

Run on 22 December 2026: macOS 27.2 (arm64), .NET SDK 11.0.101 (runtime 10.0.16 and 11.0.1), Docker 29.8.2, HashiCorp Vault 2.2.2, OpenBao 2.7.4.

| Suite | Command | Docker | Result |
|---|---|---|---|
| Fast | `dotnet test --solution Levante.Keyshift.Tests.slnf -c Release` | No | 298 on `net10.0` and `net11.0`: 297 passed, 1 skipped on macOS (reading a CRL) |
| Integration | `dotnet test --project tests/Tests.Aspire -c Release` | Yes | 59 of 59 |
| Packages | `dotnet test --project tests/Tests.Package -c Release` | No | 8 of 8 |
| Mutations | `dotnet stryker` in `tests/Tests.Unit.Core` | No | 95% for the format, cryptography and policies, threshold 90% |

The package tests require `dotnet pack` first. To run a single item: `-- --filter-trait "Acceptance=T10"`.

| ID | Verified | Where |
|---|---|---|
| T01 | Both reference containers, UUID in network byte order, `ñ` | `VectorTests` |
| T02 | 0 bytes, 1 byte, 16 MiB; one byte more is rejected before KMS | `EnvelopeEncryptorTests` |
| T03 | Two writes of the same object get different keys | `EnvelopeEncryptorTests` |
| T04 | Tampering with the context and with each protected field | `EnvelopeEncryptorTests`, `EnvelopeMigratorTests` |
| T05 | Malformed protobuf: no KMS call and no excess memory | `EnvelopeReaderTests`, `EnvelopeEncryptorTests` |
| T06 | Foreign provider, key and pair, path separators: rejected before HTTP | `EnvelopeEncryptorTests`, `VaultTransitProviderTests` |
| T07 | A wrapped key from another record does not reveal data | `EnvelopeEncryptorTests` |
| T08 | Cancellation, 3xx, 400, 403, 404, 429, 5xx, timeout, corrupted responses | `TransitErrorTests` on an in-process HTTP server |
| T09 | Token replacement, two providers in parallel, token from Vault Agent | `TokenFileTests`; `AccessTests`, `AgentTests` on real servers |
| T10 | Key rotation, data byte-for-byte identical | `EnvelopeMigratorTests`, `VaultTransitProviderTests`; `MigrationTests` on real servers |
| T11 | Identical key names, reading without the source KMS | `EnvelopeMigratorTests`; `MigrationTests` in both directions; `StoppedSourceTests` with the source container stopped halfway |
| T12 | Record rollback and repeated migration | `EnvelopeMigratorTests` |
| T13 | CAS conflict: the concurrent change is preserved | `EnvelopeMigratorTests`; `DatabaseMigrationTests` on PostgreSQL transactions |
| T14 | Policy change under load, invalid policy rejected | `PolicyReloadTests` |
| T15 | No markers in logs, metrics, spans, exceptions; buffers zeroed | `TelemetryTests`, `LeakTests`, `SensitiveBufferTests`, `SecretKeyTests` |
| T16 | The application role cannot manage keys; without `encrypt` a write fails | `AccessTests` on real servers |
| T17 | Install from a local feed on `net10.0` and `net11.0`, read in a new process | `CleanInstallTests` |
| T18 | Failure before save: the previous record stays intact | `EnvelopeMigratorTests`; `DatabaseMigrationTests` with the session killed before commit |

## Beyond T01–T18

On real servers all checks run over TLS with a CA created for the duration of the run.

| Verified | Where |
|---|---|
| Connection with a certificate from the configured CA; rejection without the CA, with a foreign CA, with an expired certificate, with a certificate for another name, with `https` to an HTTP port | `TlsTests` on real servers; `TlsTests` in `Tests.Unit.Vault` on an in-process server |
| Client certificate (mTLS): connection, rejection without it and with a certificate from a foreign CA; replacing the files without a restart | `TlsTests` on real servers; `ClientCertificateTests` on an in-process server |
| TLS key exchange group: `X25519MLKEM768` with a server that offers only it or offers it with others, `X25519` with a server without it; `net10.0` and `net11.0` with OpenSSL 3.5 | `TlsGroupTests` in containers, `tests/Tests.Unit.Vault/tls-groups.sh`; skipped in the fast suite where OpenSSL is older or absent |
| Strict TLS (ADR-017): only `X25519MLKEM768` and TLS 1.3 are offered and confirmed; a server without the group, a wrong certificate or a broken handshake gets neither a request nor a second attempt; proxy, redirect, cancellation at every stage, isolation from other connections | `Tests.Unit.StrictTls` with a Bouncy Castle server in the process on every OS of CI; all of it without skips and with an OpenSSL server in `tests/Tests.Unit.Vault/tls-groups.sh`; `TlsTests` on real servers |
| Vault Agent logs in with AppRole, replaces the expired token, the SDK keeps reading | `AgentTests` |
| The `request_id` from the SDK span finds the entry in the KMS audit log | `AuditTests` on real servers |
| Memory per operation of the core stays within the limit, on both frameworks | `CoreAllocationTests` |
| `X-Vault-Namespace`: key in a namespace, rejection without a namespace, nested namespace | `NamespaceTests` on OpenBao |

## Limits of verification

- Migration was tested on PostgreSQL 18 only, on small tables. Other databases and long runs were not tested.
- The real servers ran in development mode: in-memory storage, audit only in `AuditTests`. TLS is on; the stand CA publishes
  neither CRL nor OCSP, so revocation is tested only on fake servers: by CRL, and for strict TLS also by OCSP.
  On macOS it is tested for strict TLS with sites of public CAs instead (`PublicSiteTests`).
- Namespaces were tested on OpenBao. The SDK was not tested against Vault Enterprise.
- Clearing of copies made by the garbage collector, HTTP and TLS is not verified.
- There has been no independent security audit.
