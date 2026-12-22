[Русский](adr-006-one-write-many-read.ru.md) | **English**

# ADR-006. One write path and several read paths

Status: accepted, refined in adr-009.

## Decision

A context has one active write route and an explicit list of read routes.

## Consequences and revisit condition

All readers are updated first. A rollback requires keeping both KMSs.
