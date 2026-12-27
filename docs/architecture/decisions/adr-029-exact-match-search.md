[Русский](adr-029-exact-match-search.ru.md) | **English**

# ADR-029. Search by exact match on encrypted fields

Status: accepted, [#151](https://github.com/gardasar-code/levante-keyshift/issues/151).

## Context

Every encryption gives a different result, so search and unique indexes stop working on an encrypted column. The
[guide on existing data](../../operations/plaintext.md) names this as the first obstacle and offers no replacement. A typical case is
signing in by email.

The known answer is a second column with an HMAC of the value: equal values give equal bytes, and the database can search them and keep them
unique. The AWS Database Encryption SDK has this as [beacons](https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/beacons.html). By its documentation
they are truncated, are [meant for new databases](https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/searchable-encryption.html), and their key is
[never rotated](https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/use-hierarchical-keyring.html).

**The need is not proved:** no user has asked for it. The case for doing it is that the application would otherwise write the HMAC itself, and
[Transit answers wrong use without an error](#what-was-checked).

## Decision

**Go, with a small first version:** an index of 32 bytes, computed by the KMS, only for equality inside one tenant and one purpose. It is off
until a policy describes an index key.

1. **The index key lives in the KMS and never leaves it.** For Transit it is a key of type `hmac`, which cannot encrypt. The application role gets
   `update` on `transit/hmac/<key>` only.
2. **The index key is not a data key.** A policy where one key is named both as an index key and as a data key is rejected.
3. **Tenant and purpose are part of the input, always.** The core calculates SHA-256 over a label, the tenant, the purpose and the value, where
   each part of variable length has its length in front. The KMS receives only this digest. So one value gives different indexes for
   different tenants and purposes, even with one shared key.
4. **The key itself is separate too.** Each purpose names its own index key. If the policy uses `KeyTemplate`, the index key must
   contain `{tenant}` as well. Only then can the index key of one tenant be deleted.
5. **An index key is never rotated in place.** Rotation is a new logical key and a new column, see [below](#rotation-of-the-index-key). The Transit
   adapter always asks for version 1, so `rotate` or `auto_rotate_period` on the server does not change the results.
6. **The index is stored in full.** There is no truncation, see [below](#truncation).
7. **The application normalizes the value**, see [below](#normalization).
8. **Nothing is cached**, neither index keys nor indexes. A failed call gives an error and no index: the application must not write a record without
   an index or search without it (ADR-007).
9. **The index is a hint, not a proof.** It is not authenticated. After a search the application decrypts the record and compares the value.

### What the index discloses

| Who has what | What they learn |
|---|---|
| Only the database or its backup | Which records of one tenant and purpose have equal values, and how many of them. Without any key this can be enough: with 100 values of a typical uneven distribution (Zipf) and 100,000 rows, sorting by frequency identified 71–83% of rows |
| The database, and can add records through the application | The same, and whether a chosen value is there: they register it and look for an equal index |
| The database and a token with the `hmac` permission | Any value they can guess. Our stand calculated 155,000–515,000 indexes per second in batches, so all 10 billion ten-digit numbers take **5–18 hours** |
| The database and the index key itself | The same without the KMS: 26–39 million per second on one computer, **4–7 minutes** for the same numbers |
| Changes the database | They can put the index of one record on another. In the prototype a search for one address found the record of another person. Point 9 protects from this. A removed index hides the record, and nothing protects from that |

- **Links.** Different tenants and purposes give different indexes, so columns and tables are not linked by equal bytes. If two tables use
  the same purpose and tenant, their indexes match: a join works, and so does linking. Two indexes on related columns, such as a city and
  a postal code, can still be linked through frequencies.
- **The KMS** learns nothing it can read, but it sees the digest of the value. For a predictable value this is as good as the value to
  whoever operates the KMS. Today the KMS sees data keys and no digest of the data.
- **Length** and other metadata of the envelope stay visible as before.

### When it must not be used

- few possible values: sex, blood group, a status, a flag, a city of a small tenant;
- a very uneven distribution, where frequencies give the value away;
- values from a list or a short range, if a token with `hmac` may get into the same hands as the database: phone numbers, dates
  of birth, card and document numbers. The table above shows the price of a guess;
- several indexes on related fields of one record;
- search by a part of the value, by range or by order: this index cannot do it;
- when the search can use an identifier that is not secret.

A good fit is a value with many variants where each occurs once or a few times: an email or an account number with a random part. An email from a
leaked list can still be checked by whoever has the token.

### Normalization

The SDK takes bytes, or a string as strict UTF-8, and changes nothing, as with the [context](../../operations/context.md). The rules depend on
the field: `ToLowerInvariant` is right for an email in most applications and wrong for a case-sensitive code.

**A mistake gives no error.** In the prototype `Dup@…` was accepted next to `dup@…` in spite of the unique index, a search for `DUP@…` found
nothing, and two forms of `é` gave different indexes until `Normalize()` was called. So the rule belongs in one function used for writing and
for searching, with a test on a fixed value. Changing the rule means building the index again, as in a rotation.

### Rotation of the index key

HMAC cannot be recalculated without the value, so every record is decrypted. One column is not enough: records with the old and the new
index of one value do not conflict. The prototype inserted such a duplicate at once.

1. Create the new index key and add the second column without a unique index: it is created after step 3, when no stale values are left.
   Deploy a version that writes both and searches by the old one. If some tenants have no new key yet, their writes fail: create keys for
   all tenants first.
2. When no old instance is left, fill the second column where it is `NULL`: decrypt, calculate, save. An old instance would change the first
   column and leave the second one stale.
3. Go through the whole table: decrypt every record, calculate the new index and compare it with the second column. Where it is `NULL` or
   differs, write it with a check of the revision. A record changed by both versions during the rollout has a stale value there, not `NULL`.
   Repeat until nothing differs. PostgreSQL accepts many `NULL` values in a unique index, so the index itself does not show them.
4. Search by the new column. When no instance searches by the old one, drop its unique index, and only then deploy a version that writes only
   the new column. When no instance uses the old column, drop it and delete the old key.

Uniqueness holds all the time, because all writers fill the old column until step 4. In the prototype six writers inserted values during the
filling: 600 possible values, no duplicates in either column, 2,299–2,746 attempts refused by the database. A replacement of the KMS is the same
procedure: an index key does not move, unlike data. Losing the index key loses no data: the index is built again from the records.

The new key does not protect old backups: with the old key their indexes can still be guessed. Delete it.

### Truncation

Beacons keep only some bits of the HMAC, so that several values share one index and frequencies are harder to use. AWS
[recommends](https://docs.aws.amazon.com/database-encryption-sdk/latest/devguide/choosing-beacon-length.html) at least two values per index: 15 bits or less
for 100,000 values. The guide also describes partitions: the same value gets several indexes, and a search makes a
query for each.

The price does not fit the first version:

- **a unique index is impossible:** different values collide on purpose, and with partitions equal values do not;
- a search returns extra records, each has to be decrypted, and here every record has its own data key;
- the length depends on the future number of values and cannot be changed without a new index;
- it hides frequencies only on average. AWS itself warns about uneven and related fields.

So for a field that needs truncation the answer of the first version is "do not use an index".

### Deleting a tenant

Delete the index key together with the data key of the tenant. Then nobody can calculate the index of a guess. In the prototype the KMS refused at
once, and other tenants kept working. The indexes that remain in backups still show which records were equal. A restored
copy of the KMS returns the key, as with data keys. With one index key for all tenants this deletion is impossible.

## Alternatives

| | Index key in the KMS (chosen) | Index key wrapped by the KMS, kept in memory | Only a guide |
|---|---|---|---|
| Calls to the KMS per search | One, and one more to decrypt the record | None until the key expires, one to decrypt | The same as the way chosen by the application |
| Search with decryption, one caller, median | 0.75–2.0 ms | 0.4–1.0 ms | — |
| Theft of the process memory | Gives the token: guesses go through the KMS, are in its audit log and stop with the token | Gives the key: guesses are made anywhere and cannot be stopped | Depends on the application |
| Revoking access | At once | When the key expires in memory | Depends on the application |
| What must be stored | Nothing new | The wrapped key of every tenant and purpose. Its loss means building the index again | Depends on the application |
| Mistakes with Transit | Handled by the SDK and its tests | Handled by the SDK | Every application finds them by itself |
| Cost for the project | One interface of a provider and one service | The same, a cache and a key store | A page |

- **The key in memory** is faster by one call but brings the questions of [ADR-027](adr-027-key-caching.md), which rejected
  long-lived keys. If it is revisited, this can be considered again. The indexes would be different, so it is a new index key and not a switch.
- **Only a guide** is the fallback if this ADR is rejected. It costs little, but the application would have to use the token and TLS of the
  KMS by itself, past the SDK.
- **Deterministic encryption** instead of an index discloses the same and changes Wire v1.
- **A plain hash** can be guessed by anyone with the database, without a key or a token.

## Public API

A sketch; names may change in the implementation.

```csharp
// Levante.Keyshift.Abstractions: optional, on the same object as IKeyWrappingProvider.
public interface IIndexKeyProvider
{
    // One key, at most 128 digests of 32 bytes. 32 bytes or an error for each, in the same order.
    Task<IReadOnlyList<IndexKeyResult>> ComputeIndexBatchAsync(
        string keyId, IReadOnlyList<ReadOnlyMemory<byte>> digests, CancellationToken cancellationToken = default);
}

// Levante.Keyshift
public interface ISearchIndexer
{
    Task<byte[]> ComputeAsync(ReadOnlyMemory<byte> value, SearchIndexContext context, CancellationToken ct = default);
    Task<IReadOnlyList<SearchIndexResult>> ComputeBatchAsync(IReadOnlyList<SearchIndexItem> items, CancellationToken ct = default);
}

// The tenant and the purpose of the data and the name of the index in the policy. No ResourceId: equal values must match.
var context = SearchIndexContext.Create(tenantId, "profile.email", "v1");
```

```json
{
  "Purpose": "profile.email",
  "Tenants": { "Mode": "KeyTemplate" },
  "Write": { "ProviderId": "vault-a", "KeyId": "email-{tenant}" },
  "Indexes": [ { "Name": "v1", "ProviderId": "vault-a", "KeyId": "email-index-{tenant}" } ]
}
```

`IKeyWrappingProvider` does not change. The provider reports the ability with a new value of `ProviderCapabilities`, as for batches. A policy with
`Indexes` and a provider without the ability is rejected at the start.

**In the first version:** one value and a batch, Transit, `InMemoryKeyWrappingProvider` and contract tests, several indexes per
purpose for rotation, a guide with SQL. **Not in it:** truncation, search over tenants, parts of a value, generating SQL, EF Core, a
job for rotation, caching.

## Impact

- **Threat model.** Three new rows: equal values and frequencies are visible in storage (accepted), values can be guessed by a holder of the `hmac` permission
  (accepted), a replaced or removed index (accepted, the application compares the value). I1 is refined: with an index, theft of storage
  discloses more than metadata. The digest goes to the KMS over boundary B5.
- **Wire v1 and the AAD** do not change: the index is not in the container. But the input of the HMAC becomes a second permanent
  format from the first release, with test vectors, even if the API is experimental.
- **Dependencies and Native AOT.** No new dependencies. SHA-256 and JSON are the same as today. AOT was not checked on the prototype.
- **Accepted ADRs** do not change.

## What was checked

On 27 December 2026, HashiCorp Vault 2.2.3, OpenBao 2.7.4 and PostgreSQL 18.6 in containers, .NET 10.0.16, with a throwaway prototype outside the
repository and fake data. Both servers behave the same unless stated otherwise.

| Behavior of `transit/hmac` | Consequence |
|---|---|
| Without `key_version` the latest version is used, so after `rotate` the same value gives another result | The adapter sends the version explicitly. Version 1 gave the same result after `rotate` |
| `key_version` inside an item of `batch_input` is ignored without an error, only the one next to it works | The adapter compares the version in the answer |
| `context` is ignored, also for a key with derivation. A key of type `hmac` does not support derivation | The tenant can only be in the input or in the name of the key |
| A failed item of a batch returns HTTP 200 with `error` | Checked per item, as in [ADR-018](adr-018-batch-operations.md) |
| A key for encryption also answers `hmac` | The key type protects only in one direction, so the policy is checked locally |
| With `min_encryption_version` above it a version gives no HMAC. The same with `min_decryption_version` | Raising either of them above 1 stops writes and searches. Do not raise them for an index key |
| OpenBao refuses a request with 500 items: too many strings in JSON. 128 pass | The limit of 128 stays |
| A missing key gives an error and is not created, also with the `create` permission | A typo is noticed |
| The role can choose another `algorithm` in the body | The permission does not fix the algorithm, the adapter does |
| `type=hmac` needs an explicit `key_size`, 32 or more | For the guide |
| The audit log of Vault stores the input as its own HMAC and the name of the key in the clear. OpenBao was not checked | The name contains the tenant |

On PostgreSQL the search used the unique index (0.02–0.07 ms inside the database), the same value was refused for one tenant (`23505`) and accepted for another. The
index takes about 10 MB for 100,000 records.

**The price of a call.** The median of three passes, two runs; the spread is given as a range. The machine was busy (load average 15–50), HTTP without TLS and without network
delay:

| Median, ms | Vault, 1 caller | Vault, 16 callers | OpenBao, 1 caller | OpenBao, 16 callers |
|---|---:|---:|---:|---:|
| HMAC in Transit | 0.35–0.61 | 1.3–1.6 | 0.25–0.54 | 0.7–0.9 |
| Search: HMAC, query, decryption | 1.1–2.0 | 3.4–3.9 | 0.75–1.5 | 2.4–3.4 |
| The same with the key in memory | 0.6–1.0 | 1.9–2.1 | 0.4–0.9 | 1.4–1.6 |

So a search costs one more round trip to the KMS, and a write with an index costs one more too. With 16 callers the rate was 1.6–2.4 times
lower than with the key in memory. With a remote KMS the network delay matters more than these numbers.

**Not checked:** TLS and a real network delay, HashiCorp Vault Enterprise and HSM, other databases, .NET 11 and Native AOT, demand, and beacons
in work: they are described from the AWS documentation. The [AWS documentation](https://docs.aws.amazon.com/kms/latest/developerguide/hmac.html) says that HMAC keys in AWS KMS
accept messages up to 4,096 bytes and are not rotated automatically. The digest and the rule "a new key instead of a new
version" fit that, but it was not tried.

## Implementation

The first version is described in [search on an encrypted field](../../operations/search.md). Three details were settled while it was written:

- **The unique index on the second column is created after the full pass**, not together with the column. A stale value there could refuse
  a value that is free. The old column keeps uniqueness until then.
- **The old unique index is dropped before the version that writes only the new column.** That version leaves old values in the old column, and
  they would refuse a value that is free while instances of the previous version still write both.
- `SearchIndexContext.Create` takes the name of the index from the policy, and the name is not a part of the HMAC input.

Later ([#215](https://github.com/gardasar-code/levante-keyshift/issues/215)) point 2 was extended from logical names to the keys themselves.
`IIndexKeyProvider.GetKeyAddresses` returns the full address of a key, and the core compares the addresses of all providers. One server under two
host names, and a provider that does not implement the interface, are still not detected.

## How the implementation will be proved

- On PostgreSQL: search and uniqueness work, equal values of different tenants and purposes give different indexes, the rotation keeps uniqueness
  with parallel writers.
- On Vault and OpenBao: the result does not change after `rotate`, answers with another version, a missing item or an `error` are refused, the role has only
  `hmac` on its key, deleting the key of one tenant does not affect the others.
- Stored vectors for the input, and a contract test that every provider gives the same answer for the same digest.
- No value, digest or index in logs, metrics, spans and errors.

## Questions for the owner

On 27 December 2026 the owner accepted all recommendations below.

1. **Go or a guide only?** Recommended: go, because the mistakes above are silent. If demand matters more, publish the guide first and wait for the
   first request.
2. **Must every tenant have its own index key?** Recommended: only when the data key is per tenant, as in point 4. With a shared data key a shared
   index key is allowed, and the guide says what is lost.
3. **Release it as experimental?** Recommended: yes for the API, and the input format is permanent from the start.
4. **Before or after EF Core ([#148](https://github.com/gardasar-code/levante-keyshift/issues/148))?** Recommended: separately. The EF Core
   package can use it later.

## Consequences and revisit condition

If accepted, the application gets one more column per index, one more KMS call per search and per write, and one more key to create for each tenant and
purpose. A KMS outage stops searches by this field, as it already stops reading. Whoever gets the database learns more than today.

Revisit when [ADR-027](adr-027-key-caching.md) is changed to allow keys in memory, when somebody describes a field that needs
truncation and no uniqueness, or if nobody uses the experimental version: then remove it.
