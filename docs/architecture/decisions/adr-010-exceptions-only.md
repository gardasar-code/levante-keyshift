[Русский](adr-010-exceptions-only.ru.md) | **English**

# ADR-010. Single exception-based error model

Status: accepted.

## Decision

`Result<T>` is not used: it gets mixed with cancellation, argument and configuration exceptions anyway, and the consumer has to handle two channels. All failures are subclasses of `KeyshiftException` with one of nine codes.

A missing key and denied access are intentionally indistinguishable: both produce `KeyUnavailable`. Key revocation is not guessed from HTTP 400.

## Consequences and revisit condition

The cost of an exception is small next to a network call. A new error code is an extension of the public contract.
