[Русский](adr-021-compatibility.ru.md) | **English**

# ADR-021. Compatibility from the first stable version

Status: accepted, [#139](https://github.com/gardasar-code/levante-keyshift/issues/139) and
[#140](https://github.com/gardasar-code/levante-keyshift/issues/140).

## Context

Encrypted records live longer than versions of a library. Until 0.1.0 nothing said whether they stay readable. The public API is also
fixed by the first stable version.

## Decision

1. Wire v1 stays readable in every later version. The full text of the promise is in
   [compatibility](../../reference/compatibility.md). The format has not changed since `0.1.0-preview.1`, so records of previews are
   covered too. The same holds for the binding passed to the KMS (ADR-013) and for the substitution of `{tenant}`.
2. Stored envelopes are part of the tests. The tests hold hashes of the envelopes, so generating the vectors again cannot hide a change.
3. Before 1.0 a minor version may break the API, settings and telemetry, a patch may not.
4. The interfaces for calling (`IEnvelopeEncryptor`, `IEnvelopeMigrator`) may get new members. The interface for adapters does not:
   new abilities are optional interfaces, as in ADR-016 and ADR-018.
5. `EnvelopeFormat.ReadUnverifiedRoute` returns the provider, key and algorithm of a record without the KMS and the policy. It is needed to count
   the records left on an old route. The values are not authenticated, so nothing in the SDK makes decisions by them.
6. `TenantId` stays a `Guid`, and an empty one stays forbidden. The AAD has 16 bytes for it, and another type is a new format. How to
   use it without tenants or with string identifiers is described in [choosing the context](../../operations/context.md).

## Alternatives

| Option | Why not |
|---|---|
| Promise reading only until the next major version | Users would have to re-encrypt archives to update a library |
| Promise nothing before 1.0 | Data written with 0.x is real data |
| A string tenant in the API, turned into a `Guid` by the SDK | A hidden rule of conversion becomes part of the format. The application can do the same openly |
| Allow `Guid.Empty` as "no tenant" | A forgotten tenant would look like a valid one |
| `TryReadUnverifiedRoute` with `bool` | It would hide the difference between damaged data and a newer format. Can be added later |

## Consequences and revisit condition

The reader of Wire v1 and both ciphers stay in the code forever. Revisit points 3 and 4 before 1.0.
