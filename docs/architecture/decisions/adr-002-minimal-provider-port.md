[Русский](adr-002-minimal-provider-port.ru.md) | **English**

# ADR-002. Minimal provider port

Status: proposed, refined in adr-011.

## Decision

The KMS port consists of `Wrap` and `Unwrap`. Everything else is declared as capabilities.

## Consequences and revisit condition

New adapters need shared contract tests: the `Levante.Keyshift.Testing` package.
