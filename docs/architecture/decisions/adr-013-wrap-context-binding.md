[Русский](adr-013-wrap-context-binding.ru.md) | **English**

# ADR-013. Binding the wrapped key to the context

Status: accepted.

## Decision

The Vault adapter passes `associated_data` = SHA-256 of the canonical AAD to Transit. A wrong context is rejected by the KMS itself.

Verified on 21 December 2026 on HashiCorp Vault 2.2.2 and OpenBao 2.7.4: `encrypt` and `decrypt` check `associated_data`, but **`rewrap` ignores this parameter** and responds with `400`. Therefore, for a bound key the adapter performs rotation as `decrypt` + `encrypt`, and the migration role needs both permissions. For an unbound key the server-side `rewrap` is used, in which the DEK does not leave the KMS.

The binding flag is set per logical key and is not stored in the container. It cannot be changed for an existing `KeyId`: a new `KeyId` and a migration are required.

## Consequences and revisit condition

Revisit when the servers start supporting `associated_data` in `rewrap`.
