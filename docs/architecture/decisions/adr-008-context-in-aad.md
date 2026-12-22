[Русский](adr-008-context-in-aad.ru.md) | **English**

# ADR-008. Context bound to data through AAD

Status: proposed.

## Decision

The trusted tenant, purpose and stable resource ID are included in the AAD.

## Consequences and revisit condition

Renaming the context requires re-encryption. Authorization remains the application's responsibility.
