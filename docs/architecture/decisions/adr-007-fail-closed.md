[Русский](adr-007-fail-closed.ru.md) | **English**

# ADR-007. Fail closed

Status: proposed.

## Decision

On any protection error the operation ends without data and without automatically choosing another algorithm or KMS.

## Consequences and revisit condition

During a KMS outage part of the service is unavailable. Load limiting and a recovery plan are needed.
