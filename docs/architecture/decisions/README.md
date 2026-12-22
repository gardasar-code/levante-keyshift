[Русский](README.ru.md) | **English**

# Architecture decisions

| ADR | Decision | Status |
|---|---|---|
| [001](adr-001-application-envelope-encryption.md) | Application-level envelope encryption | Proposed |
| [002](adr-002-minimal-provider-port.md) | Minimal provider port | Proposed, refined in ADR-011 |
| [003](adr-003-vault-transit-first.md) | First adapter: Vault Transit | Proposed |
| [004](adr-004-versioned-protobuf.md) | Versioned Protobuf and independent AAD | Proposed, refined in ADR-012 |
| [005](adr-005-separate-rotation.md) | Separate algorithm, DEK and KEK changes | Proposed |
| [006](adr-006-one-write-many-read.md) | One write path and several read paths | Proposed, refined in ADR-009 |
| [007](adr-007-fail-closed.md) | Fail closed | Proposed |
| [008](adr-008-context-in-aad.md) | Context bound to data through AAD | Proposed |
| [009](adr-009-policy-routing.md) | Policy routing by purpose | Accepted |
| [010](adr-010-exceptions-only.md) | Single exception-based error model | Accepted |
| [011](adr-011-buffers-and-key-ownership.md) | Buffer API and DEK ownership | Accepted |
| [012](adr-012-wire-prefix-and-commitment.md) | Format prefix and key commitment | Accepted |
| [013](adr-013-wrap-context-binding.md) | Binding the wrapped key to the context | Accepted |
| [014](adr-014-package-layout.md) | Package layout | Accepted |

ADRs 001–008 were carried over from the [original design set](../../design/original/docs/adr.md) (in Russian); 009–014 were accepted during the architecture review.
