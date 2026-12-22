[Русский](adr-001-application-envelope-encryption.ru.md) | **English**

# ADR-001. Application-level envelope encryption

Status: accepted.

## Decision

Data is encrypted inside the application process; only the DEK and, with context binding, a hash of the context are sent to the KMS. This reduces the amount of trusted data and the load on the KMS.

## Consequences and revisit condition

One KMS call per encryption or decryption; migrating a record may take several. Revisit if a plaintext DEK in application memory is forbidden or if the SLO is violated.
