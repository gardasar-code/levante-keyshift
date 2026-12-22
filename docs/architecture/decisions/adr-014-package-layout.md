[Русский](adr-014-package-layout.ru.md) | **English**

# ADR-014. Package layout

Status: accepted.

## Decision

Migration is part of the core: in V1 it is a single operation on a single container without a database. `Abstractions` is separate and depends only on the BCL so that adapter authors do not pull in DI. `Testing` ships as a preview and does not reference a test framework.

The core and the adapters do not know about each other. All packages are released with the same version.

## Consequences and revisit condition

A separate migration package will be needed together with the background worker in V2.
