[Русский](adr-023-key-version-in-record.ru.md) | **English**

# ADR-023. Key version of a record without the KMS

Status: accepted, [#185](https://github.com/gardasar-code/levante-keyshift/issues/185).

## Context

After a rotation in Transit the route of a record does not change, so `ReadUnverifiedRoute` does not show which records still use the
old key version. Two things suffer:

- before raising `min_decryption_version` the operator cannot count the records that would become unreadable;
- a repeated migration pays for every record: the adapter first calls `rewrap`, or `decrypt` and `encrypt` for a key with
  `ContextBinding`, and only then compares the versions.

The version is already in the record: `wrapped_dek` of Transit starts with `vault:vN:`. The core treats this field as opaque bytes and
knows nothing about Transit (ADR-014).

## Decision

Two public methods, one in each package. The application connects them.

```csharp
// Levante.Keyshift, class EnvelopeFormat
public static ReadOnlySpan<byte> ReadUnverifiedWrappedKey(ReadOnlySpan<byte> envelope);

// Levante.Keyshift.Vault, new static class VaultTransitCiphertext
public static bool TryReadUnverifiedKeyVersion(ReadOnlySpan<byte> wrappedKey, out int version);
```

1. `ReadUnverifiedWrappedKey` checks the envelope as strictly as `ReadUnverifiedRoute` and throws the same `EnvelopeFormatException`. It
   returns a part of the given envelope and copies nothing. A span does not print its contents, so the wrapped key does not
   get into a log by accident.
2. `TryReadUnverifiedKeyVersion` returns `false` for anything that is not a Transit ciphertext with a version from 1 to
   `int.MaxValue` without leading zeros. It does not throw: in a storage with several providers a foreign wrapped key is normal.
3. Neither method calls the KMS or needs the policy, the context or DI. `Unverified` in the names means the same as in
   `ReadUnverifiedRoute`: whoever can change the record can change the value.
4. A record is skipped only when its version was read and is not older than the current one. A record whose version was not read goes to the
   migrator.
5. Versions are compared only within one route. With `KeyTemplate` every tenant has its own key and its own version numbers.
6. The count and the selection save KMS calls but prove nothing. A full pass of the migrator still decides whether
   `min_decryption_version` may be raised. The migrator does not use these methods and does not skip records.

Wire v1, the AAD, `IKeyWrappingProvider` and the dependencies do not change.

## Alternatives

| Option | Why not |
|---|---|
| Leave it as it is | An application can parse the envelope by `envelope.proto` today, but then everyone writes a parser without our strict checks, and a repeated pass still pays for every record |
| The version in `EnvelopeRoute` | The core would have to know the format of Transit, against ADR-014 |
| One method in the Vault package that takes an envelope | That package depends only on `Abstractions` and would need the core |
| An optional interface of the provider, as in ADR-016 | Needs a configured provider to parse a few bytes, and promises a version for every KMS. There is only one adapter now, so there is nothing to generalize from |
| A separate version field in the record, as in Vellum | A new format and a second copy of the value that can differ from the ciphertext |
| The migrator skips records with the current version | Skips the check of the wrapped key because of a value that is not authenticated, and the application would need the right to read the key settings |

## Consequences and revisit condition

The public API grows by one type and two methods, all of them permanent (ADR-021). The wrapped key becomes easier to get, but whoever has the envelope already has it:
it is useless without `decrypt` in the KMS. It must still not be logged.

The threat model gets a line: a changed version hides a record from the selection, and only the full pass finds it.

The current version comes from `latest_version` of `transit/keys/<name>`, which is a right of the operator and not of the application.

Revisit when a second KMS adapter appears (#150): if its wrapped key also shows a version, a common interface may be worth it.
