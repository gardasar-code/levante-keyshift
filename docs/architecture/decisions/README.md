[Русский](README.ru.md) | **English**

# Architecture decisions

| ADR | Decision | Status |
|---|---|---|
| [001](adr-001-application-envelope-encryption.md) | Application-level envelope encryption | Accepted |
| [002](adr-002-minimal-provider-port.md) | Minimal provider port | Accepted, refined in ADR-011 |
| [003](adr-003-vault-transit-first.md) | First adapter: Vault Transit | Accepted |
| [004](adr-004-versioned-protobuf.md) | Versioned Protobuf and independent AAD | Accepted, refined in ADR-012 |
| [005](adr-005-separate-rotation.md) | Separate algorithm, DEK and KEK changes | Accepted |
| [006](adr-006-one-write-many-read.md) | One write path and several read paths | Accepted, refined in ADR-009 |
| [007](adr-007-fail-closed.md) | Fail closed | Accepted |
| [008](adr-008-context-in-aad.md) | Context bound to data through AAD | Accepted |
| [009](adr-009-policy-routing.md) | Policy routing by purpose | Accepted |
| [010](adr-010-exceptions-only.md) | Single exception-based error model | Accepted |
| [011](adr-011-buffers-and-key-ownership.md) | Buffer API and DEK ownership | Accepted |
| [012](adr-012-wire-prefix-and-commitment.md) | Format prefix and key commitment | Accepted |
| [013](adr-013-wrap-context-binding.md) | Binding the wrapped key to the context | Accepted |
| [014](adr-014-package-layout.md) | Package layout | Accepted |
| [015](adr-015-token-in-memory.md) | The Vault token stays a string | Accepted |
| [016](adr-016-local-route-check.md) | Local check of policy routes | Accepted |
| [017](adr-017-strict-hybrid-tls.md) | Mandatory hybrid TLS to the KMS | Accepted |
| [018](adr-018-batch-operations.md) | Batch operations | Accepted |
| [019](adr-019-second-data-cipher.md) | Second data cipher | Accepted |
| [020](adr-020-archive-for-recipient.md) | Archives for a recipient without access to the KMS | Accepted, refined in ADR-022 |
| [021](adr-021-compatibility.md) | Compatibility from the first stable version | Accepted |
| [022](adr-022-data-for-outside-recipient.md) | Data for a recipient outside the KMS | Accepted |
| [023](adr-023-key-version-in-record.md) | Key version of a record without the KMS | Accepted |
| [024](adr-024-kms-loss.md) | Reading data when the KMS is lost | Proposed |
| [024](adr-024-kms-loss.md) | Reading data when the KMS is lost | Accepted |
| [025](adr-025-second-kms.md) | Second KMS adapter: AWS KMS | Proposed |
| [025](adr-025-second-kms.md) | Second KMS adapter: AWS KMS | Accepted |
| [026](adr-026-ef-core.md) | Entity properties in EF Core | Proposed |
| [026](adr-026-ef-core.md) | Entity properties in EF Core | Accepted |
| [027](adr-027-key-caching.md) | Fewer KMS calls through key caching | Proposed |
| [027](adr-027-key-caching.md) | Fewer KMS calls through key caching | Accepted |
| [028](adr-028-large-objects.md) | Objects larger than 16 MiB | Proposed |
| [028](adr-028-large-objects.md) | Objects larger than 16 MiB | Accepted |
| [029](adr-029-exact-match-search.md) | Search by exact match on encrypted fields | Proposed |
| [029](adr-029-exact-match-search.md) | Search by exact match on encrypted fields | Accepted |

ADRs 001–008 were carried over from the [original design set](../../design/original/docs/adr.md) (in Russian) and accepted on 22 December 2026 after a check against the code; 009–014 were accepted during the architecture review.
