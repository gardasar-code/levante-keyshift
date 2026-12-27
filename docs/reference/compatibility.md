[Русский](compatibility.ru.md) | **English**

# Compatibility

What stays the same between versions of the packages and what may change. The reasons are in
[ADR-021](../architecture/decisions/adr-021-compatibility.md).

## Records

**Every later version of the SDK reads records of [Wire v1](format.md), including 1.0 and newer.** This covers both algorithms and
records written by any preview or release candidate of 0.1.0. If one of the ciphers is broken one day, a new version may refuse it by default, but a
setting to read and migrate old records will remain.

- Wire v1, its AAD, the [binding](format.md#binding-in-the-kms) that the KMS checks and the names made from `{tenant}` do not change. A
  change means a new format version with its own number.
- A new format version or algorithm appears for reading first. Writing it is a separate step that you turn on after all
  instances are updated.
- The other direction does not work: an older version rejects a format or an algorithm that it does not know with
  `UnsupportedFormat`. Before going back to an older version, check what is already written.

CI reads stored envelopes through the public API and moves them to another key (`CompatibilityTests`).

This promise covers what the SDK controls. To read a record you also need:

- **the key in the KMS:** without it the record is lost, whatever the version of the SDK is;
- **a route to it in the policy** and the same `KeyId` and `ProviderId`: they are written in the record;
- **the same context:** see [choosing the context](../operations/context.md);
- **a platform with the cipher of the record:** .NET takes AES-GCM and ChaCha20-Poly1305 from the operating system.

## Packages

Versions follow [Semantic Versioning](https://semver.org/). Before 1.0:

| Part | Patch, 0.x.Y | Minor, 0.X |
|---|---|---|
| Public API and behavior | Compatible | May break |
| Settings and their defaults | Compatible | May break |
| Names of metrics, spans and their attributes | Compatible | May break |
| `KeyshiftErrorCode` and `LKS` codes | A code keeps its meaning, new ones may appear | The same |
| Message texts | May change | May change |

- A patch may fix behavior that contradicts the documentation.
- A breaking change is marked "Breaking:" in the [changelog](../../CHANGELOG.md) together with what to do. A fix of a vulnerability
  may be an exception to this table.
- `IEnvelopeEncryptor` and `IEnvelopeMigrator` are made to be called, not implemented: a minor version may add members to them.
- `IKeyWrappingProvider`, `IBatchKeyWrappingProvider` and `IKeyRouteValidator` are made to be implemented. A new ability of a provider
  comes as a separate optional interface, also before 1.0.
- `Levante.Keyshift.Testing` may get stricter checks in a minor version, so an adapter that passed may stop passing.
- `Levante.Keyshift.Vault.StrictTls` (`LKS9001`) and `Levante.Keyshift.EntityFrameworkCore` (`LKS9002`) are experimental: they may change
  or disappear in any version. Records written through the EF Core package are ordinary Wire v1, and the core can always read them.
- The [search index](../operations/search.md) is experimental (`LKS9003`): its API may change in any version. The
  [bytes of the index](format.md#search-index) do not change, so stored indexes stay valid.
- Update all `Levante.Keyshift*` packages together.

Only the latest version gets fixes, see the [security policy](../../SECURITY.md).
