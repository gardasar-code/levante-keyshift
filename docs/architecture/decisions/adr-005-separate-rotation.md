[Русский](adr-005-separate-rotation.ru.md) | **English**

# ADR-005. Separate algorithm, DEK and KEK changes

Status: proposed.

## Decision

KEK rotation and a KMS change replace only the wrapped key. An algorithm change requires re-encryption.

## Consequences and revisit condition

Different migration procedures and tracking of the state of each record.
