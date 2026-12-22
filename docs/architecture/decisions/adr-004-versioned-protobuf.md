[Русский](adr-004-versioned-protobuf.ru.md) | **English**

# ADR-004. Versioned Protobuf and independent AAD

Status: accepted, refined in adr-012.

## Decision

The container is a constrained protobuf message; the AAD is built separately and canonically.

## Consequences and revisit condition

Requires strict parsing, permanent test vectors and keeping old readers working.
