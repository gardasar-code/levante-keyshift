[Русский](audit.ru.md) | **English**

# Materials for an independent audit

Where to look, what must always hold, and what we doubt ourselves. Threats and residual risks are in the
[threat model](../architecture/threat-model.md).

## Scope

| Part | Path | Why it matters |
|---|---|---|
| Format | `src/Keyshift/Format`, [format.md](../reference/format.md), `contracts/envelope.proto` | Parses untrusted bytes |
| Cryptography | `src/Keyshift/Crypto`, `src/Keyshift.Abstractions/SecretKey.cs` | AES-256-GCM, ChaCha20-Poly1305, commitment, AAD |
| Policies | `src/Keyshift/Policies` | Decides which key is allowed |
| Operations | `src/Keyshift/EnvelopeEncryptor.cs`, `EnvelopeMigrator.cs`, `ProviderCalls.cs` | Order of checks |
| Vault adapter | `src/Keyshift.Vault` | TLS, token, parsing of KMS responses |
| Strict TLS, experimental | `src/Keyshift.Vault.StrictTls`, [ADR-017](../architecture/decisions/adr-017-strict-hybrid-tls.md) | Its own TLS 1.3 client on Bouncy Castle: key exchange group, server and client certificates |
| EF Core, experimental | `src/Keyshift.EntityFrameworkCore`, [ADR-026](../architecture/decisions/adr-026-ef-core.md) | Builds the context from the entity, compares the tenant |
| Release | `.github/workflows/release.yml`, `build/` | Origin of the packages |

Out of scope: `samples/`, `docs/design/original/`, the server side of Vault and OpenBao. `Levante.Keyshift.Testing` is not for
production.

## Invariants

A violation of any of them is a vulnerability.

| # | Invariant | Code | Tests |
|---|---|---|---|
| 1 | A DEK is random and is used for one plaintext only | `SecretKey.Generate`, `EnvelopeEncryptor` | `EnvelopeEncryptorTests` |
| 2 | Data is returned only after the commitment and the tag are verified | `EnvelopeCipher.Open` | `EnvelopeEncryptorTests`, `VectorTests` |
| 3 | The KMS is not called before the format and the policy are checked | `EnvelopeEncryptor`, `EnvelopeMigrator` | `EnvelopeEncryptorTests` |
| 4 | The provider, key and address from a container are never used directly, only compared with the policy | `PolicySnapshot.ResolveRead`, `TransitKeyMap` | `EnvelopeEncryptorTests`, `VaultTransitProviderTests` |
| 5 | Two different contexts never give the same AAD | `AssociatedData.Create` | `VectorTests` |
| 6 | Everything the reader accepts is read the same way by `Google.Protobuf` | `EnvelopeReader` | `EnvelopeFuzzTests`, `tests/Tests.Fuzzing` |
| 7 | An operation uses one policy snapshot from start to finish | `PolicySnapshotHolder` | `PolicyReloadTests` |
| 8 | The token is sent only over a verified connection, unless `AllowInsecureHttp` is on | `TransitClient`, `StrictTlsConnector` | `TlsTests`, `Tests.Unit.StrictTls` |
| 9 | Messages, metrics and spans contain no secrets, context or key names | All of `src/` | `TelemetryTests`, `LeakTests` |
| 10 | Migration to another key does not change the data, nonce, tag or commitment | `EnvelopeMigrator` | `EnvelopeMigratorTests` |
| 11 | Migration to another key returns a result only if the new wrapped key gives the DEK of the same record | `EnvelopeMigrator` | `EnvelopeMigratorTests` |
| 12 | A search index depends on the tenant, the purpose and the whole value; the KMS never receives the value itself | `SearchIndexInput`, `SearchIndexer` | `SearchIndexerTests` |
| 13 | The key of a search index is not used by a route or by another index of any policy, also under another name or through another provider with the same address. Not detected: one server under two host names, and a provider that does not report key addresses | `PolicySnapshot`, `VaultTransitProvider` | `SearchIndexPolicyTests`, `TransitSearchIndexTests` |

The caller must not change the passed buffers until the operation completes.

## What we ask to check first

1. **One key for two purposes.** The DEK is used directly for both the data cipher and HMAC-SHA256, without key derivation. The key is
   single-use, and the reasoning is in [ADR-012](../architecture/decisions/adr-012-wire-prefix-and-commitment.md). Is this enough?
2. **What the commitment covers.** It covers the DEK and the context, but not the nonce and the ciphertext, those are protected by the tag.
3. **The route outside the AAD.** The provider and the key name are not authenticated, so that the KMS can be changed without
   re-encryption. The protection is the comparison with the policy.
4. **Rotation of a bound key.** Transit does not support `associated_data` in `rewrap`, so the DEK is briefly in the memory of
   the migration process ([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.md)).
5. **Clearing memory** in .NET: what is left in the garbage collector, `HttpClient` and TLS buffers.

## What has already been checked

| Check | Result |
|---|---|
| Fuzzing, 10 minutes | 25 million inputs, no crashes. One defect was found and fixed earlier (#6) |
| Mutation testing of the format, cryptography and policies | At least 90%, CI fails below that |
| Claude Security, an automated scan of `src/` by AI agents, 22 December 2026 | One low-severity finding, fixed (#7). `Levante.Keyshift.Vault.StrictTls` did not exist yet |
| CodeQL `security-extended` | On every PR |
| Real Vault and OpenBao | [Acceptance results](acceptance.md) |

None of this is an independent audit. Not checked: OCSP with the TLS of the platform, Vault Enterprise, timing attacks.
Migration was tested on PostgreSQL only.

## How to run

```bash
dotnet test --solution Levante.Keyshift.Tests.slnf -c Release
```

Integration tests need Docker, commands are in [acceptance.md](acceptance.md). Fuzzing is described in
[tests/Tests.Fuzzing](../../tests/Tests.Fuzzing/README.md), test vectors in [tests/vectors](../../tests/vectors/README.md).

Report findings privately, as described in [SECURITY.md](../../SECURITY.md).
