[Русский](adr-001-application-envelope-encryption.ru.md) | **English**

# ADR-001. Application-level envelope encryption

Status: proposed.

## Decision

Data is encrypted inside the application process; only the DEK is sent to the KMS. This reduces the amount of trusted data and the load on the KMS.

## Consequences and revisit condition

One KMS call per operation. Revisit if a plaintext DEK in application memory is forbidden or if the SLO is violated.
