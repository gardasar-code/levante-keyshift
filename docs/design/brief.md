[Русский](brief.ru.md) | **English**

# Agreed brief

Agreed on: 21 December 2026. Where it differs from the [original design set](original/README.md) (Russian source material), this document takes precedence.

## Language

Identifiers are in English. XML documentation, comments, documentation, exception messages and commits
are in Russian. Every exception message contains an `LKS####` code. The README has a short English section.

> Changed in #20 and #22: documentation is in English with a Russian copy in `*.ru.md`; XML documentation, comments,
> exception messages and commits are in English. The `LKS####` code in every exception message stays.

## Error model

`Result<T>` is not used. Methods return values directly; all failures are reported through the
`KeyshiftException : CryptographicException` hierarchy with the `Code` and `IsTransient` properties. Cancellation is
`OperationCanceledException`, invalid arguments are `ArgumentException`, invalid startup configuration is
`OptionsValidationException`. The "is this an envelope?" check runs without exceptions: `EnvelopeFormat.IsEnvelope`.

## Packages

| Package | Contents |
|---|---|
| `Levante.Keyshift.Abstractions` | Ports, `EncryptionContext`, `SecretKey`, exceptions. BCL only |
| `Levante.Keyshift` | Encryption, migration, policies, codec, DI, metrics |
| `Levante.Keyshift.Vault` | Transit adapter for HashiCorp Vault and OpenBao |
| `Levante.Keyshift.Testing` | Preview: test KMSs and adapter contract tests |

## Policies

Routing by `purpose`: one write route and a list of read routes. Tenant mode: any, an explicit
list, or a `KeyId` template. A logical `KeyId` is explicitly mapped to a Transit key name. The provider's `ReadOnly`
mode is a second line of defense. The route is checked before any network call.

## Stages

0. Design. 1. Skeleton and CI. 2. Format and crypto core. 3. Service, policies, DI, metrics.
4. Vault adapter and Aspire. 5. Migration. 6. Demo, benchmarks, documentation, local feed.

Acceptance T01–T18 is described in the [matrix](../development/acceptance.md). Production readiness is not claimed
until an independent security review.
