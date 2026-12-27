[Русский](adr-027-key-caching.ru.md) | **English**

# ADR-027. Fewer KMS calls through key caching

Status: accepted, [#153](https://github.com/gardasar-code/levante-keyshift/issues/153).

## Context

Every operation on one record calls the KMS. [Batches](adr-018-batch-operations.md) help only with groups of records. Other libraries
keep a key in memory for some time. This ADR answers whether Keyshift should offer such a cache, off by default.

The boundaries are given: every record keeps its own data key, there is no separate key store, a cached key is limited by time, number
of uses and tenant, and after a hard deadline a revoked access stops reading.

## Decision

**No-go.** Keyshift does not add a cache. "Data keys are not cached" stays true, and Wire v1, the public API and the threat model do
not change.

1. **The need is not proved.** Nobody has described a system for which single calls and batches are not enough. The measurements below
   show where such a system would begin.
2. **An intermediate key saves calls only in some systems.** It saves almost all of them on writes for a few tenants and on reads of
   fresh records. With many tenants or old records it saves little or nothing.
3. **An intermediate key is permanent.** Its layout inside `wrapped_dek` would have to be read forever, like Wire v1, even if the cache
   is later removed.
4. **A cache of data keys has no such price, but helps only repeated reads of the same record.** An application can do this without the
   SDK, see [below](#cache-of-data-keys).

Until then: raise `MaxConcurrency`, use batches for groups, and place the KMS close to the application.

## When calls are not enough

Measured with a throwaway prototype on 27 December 2026: Vault 2.2.3 in a container, TLS, HTTP/2, no audit log, records of 4 KiB,
.NET 11.0.1, macOS, a shared machine with load average 7–24. Three passes for each delay, the table shows the lowest and the highest
result. The intermediate key is valid for 60 seconds and 10,000 uses. The absolute numbers are lower than in
[performance.md](../../development/performance.md#with-a-real-vault), so do not compare the two.

| Writing one record at a time | Round trip 0.2–0.3 ms | 5.4–5.6 ms | 11–12 ms |
|---|---:|---:|---:|
| One caller, p50, ms | 0.45–0.49 | 6.3–6.6 | 12.6–12.7 |
| 64 callers, records/s | 6,700–7,100 | 5,700–6,200 | 4,200–4,300 |
| 256 callers, `MaxConcurrency = 256`, records/s | 6,400–7,400 | 4,300–7,500 | 7,000–7,200 |
| 4,000 records/s offered, failed | 0 | 0 | 0 |
| 8,000 records/s offered, failed | 6–20% | 23–28% | 43–46% |
| 8,000 records/s offered, `MaxConcurrency = 256`, failed | 4–16% | 4–66% | 6–33% |
| Intermediate key in memory, one caller, p50, ms | 0.005 | 0.005–0.007 | 0.005 |
| Intermediate key in memory, 64 callers, records/s | 210,000–260,000 | 150,000–200,000 | 150,000–160,000 |

The error codes of the failed operations were not recorded. Reading gives the same picture, except for one pass at 5.6 ms, where 26% of
4,000 reads per second failed. The key in memory took 0.0002 KMS calls per record.

So single calls and batches are not enough only when one of these is true:

- **One instance needs more than about 4,000 single records per second.** At about 7,000 its only HTTP/2 connection is full, and
  `MaxConcurrency` no longer helps. Before a cache there are more instances or more connections: over
  [HTTP/1.1](../../development/performance.md#strict-tls-and-the-usual-one) writes with 64 threads were 2–3 times faster.
- **One round trip per record is too long.** A batch does not shorten it. This matters when the whole operation has a budget of a few
  tens of milliseconds and the KMS is far away.
- **The KMS itself is full or has a quota.** We have not found the limit of a Vault server. In cloud services there is one: AWS KMS
  allows [10,000 symmetric operations per second](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html) by
  default in most regions, for the whole account. Keyshift has no adapter for it today
  ([#150](https://github.com/gardasar-code/levante-keyshift/issues/150)).

AWS advises the same for its own library: use caching
[only when it is required to meet performance goals](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/data-key-caching.html).

### How many calls would really be saved

The measurement above is the best case: one tenant, and the key is always in memory. The next table is a **calculation, not a
measurement**: a simulation of reads and a formula for writes. Four instances make 100 writes and 400 reads per second together. All
tenants are equal and have a key of their own. Each instance makes a new intermediate key per tenant at each deadline. The numbers are
KMS calls per record; today it is 1.

| Tenants | Deadline | Write | Read, a record about a minute old | Read, any record of the last 30 days |
|---:|---:|---:|---:|---:|
| 1 | 1 min | 0.001 | 0.005 | 0.97 |
| 1 | 5 min | 0.0003 | under 0.001 | 0.52 |
| 100 | 1 min | 0.13 | 0.20 | 1.0 |
| 100 | 5 min | 0.03 | 0.03 | 0.99 |
| 10,000 | 1 min | up to 2 | 0.68 | 1.0 |
| 10,000 | 5 min | about 1.1 | 0.43 | 1.0 |

- Without a common store, each instance makes its own intermediate keys. In a month one tenant gets tens of thousands of them, so two old
  records rarely share a key that is still in memory.
- With many tenants a write costs **more** than today: a new intermediate key has to be wrapped and checked.
- A cache of data keys gave 0.63–0.76 for fresh records, 1.0 for old ones, and saves nothing on writes.

## Alternatives

| | Batches, as today | Intermediate key inside `wrapped_dek` | Cache of data keys |
|---|---|---|---|
| First read of a record | 1 call | 0 or 1 | 1 |
| Repeated read | 1 call | 0 or 1 | 0 |
| Write | 1 call, or 1 per group | 1 call per thousands of records of one tenant | 1 call |
| Records opened by one leaked key | 1 | All records under it, up to the limit of uses | 1 |
| Wire v1 | — | Not changed, but `wrapped_dek` gets a permanent layout of ours | Not changed |
| Context checked by the KMS | Every operation | **No longer** | The first read |
| Revoked access | Stops at once | Stops at the deadline | Stops at the deadline |
| Entries in the KMS audit log | Every record or batch | One per intermediate key and instance | The first read only |
| Undo | — | Only by rewrapping all records | Turn it off |

### Intermediate key inside `wrapped_dek`

A decorator of a provider creates a random intermediate key, wraps it in the KMS once, wraps data keys with it in the process, and stores
the wrapped intermediate key next to each wrapped data key. We built one to check the assumptions, on Vault 2.2.3 and OpenBao 2.7.4.

| Question | Answer |
|---|---|
| Does it fit? | Yes. The envelope grew by 64 bytes, from 4,272 to 4,336. The limit of `wrapped_dek` is 16 KiB |
| Is Wire v1 changed? | No. But older versions of the SDK, and any instance without the decorator, parse the record and cannot read it |
| Contract tests | Passed, rotation included, with and without binding in the KMS |
| Dependencies and Native AOT | AES-GCM of .NET is enough. The prototype needed reflection to create a `SecretKey`, which only the SDK can do, so the feature would have to live in the SDK. AOT was not checked |
| Limit by tenant | **Impossible with a shared key**: a provider receives the `KeyId` and a hash of the context, not the tenant. It needs `KeyTemplate` or a change of `WrapContext` |
| `ContextBinding` | The KMS binds the intermediate key to something common, such as the `KeyId`. The hash of the record's context goes into the AAD of the local wrapping: a wrong context is still rejected, but by our process and not by the KMS. This contradicts [ADR-013](adr-013-wrap-context-binding.md) |
| Moving to another KMS | Works: 100 records were moved in each direction between the two servers, with an intermediate key at the source, at the target and at both. But the migrator's check of the new wrapping is answered from memory, so the decorator itself has to unwrap each new intermediate key in the KMS before the first use |
| Rotation in one KMS | Transit returns new bytes for each `rewrap`. After the rotation of 1,000 records with one intermediate key, reading them took **1,000 calls instead of 1**. To avoid this, the layout needs an identifier of the key |
| Records written after a rotation | Until the deadline they still get the **old** version. The migration may start only after it |
| Key version of a record | The planned reader ([#185](https://github.com/gardasar-code/levante-keyshift/issues/185)) expects `vault:vN:` at the start of `wrapped_dek` and would have to know our layout |

**AES-GCM limits.** Many data keys would be wrapped with one key and random 96-bit nonces.
[NIST SP 800-38D](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf), section 8.3, allows at most 2^32 such
encryptions per key over all instances. At 1,000 writes per second this takes about 50 days, so any reasonable deadline comes first. With
10,000 uses the probability of a repeated nonce is below 10^-21. This holds only if an instance **never** writes with an intermediate
key that it read from a record: then nobody could count the uses. The limit of uses is needed for another reason: it is the number of
records that one leaked key opens.

**A leaked intermediate key** opens every record under it to whoever has the storage: without the KMS, without an entry in its log, and
forever. Revoking the token, raising `min_decryption_version` or deleting the key in the KMS does not help; the records have to be
encrypted again with new data keys. Today a leaked data key opens one record. For an attacker inside a running process this changes little:
the token there already opens everything it is allowed to. The difference is a memory dump or swap found later, when the token has expired.

### Cache of data keys

The provider remembers a data key by the `KeyId`, the hash of the context and the hash of `wrapped_dek`. Nothing changes in the records. A
wrong context is not found in the cache and goes to the KMS, which rejects it. Migration and key versions are not affected.

It saves only repeated reads of the same record in the same instance before the deadline. An application with such reads can keep the
decrypted value for the same time: this saves the decryption too and exposes the same record.

The SDK is not needed for this: a decorator that uses only the public API of `IKeyWrappingProvider` and `SecretKey` passed the contract
tests on both servers. Whoever writes one is responsible for the deadline, the limits and the zeroing.

### Only batches

They stay as they are: they cover groups of records and keep every property. For one record they do nothing.

## What any cache takes away

**Revocation.** We read and wrote in a loop with a deadline of 2 seconds and took the access away: with a policy, by pausing the server
and by deleting the key, 10 times each on both servers. Without a cache no read succeeded afterwards. With either cache the last one came up
to 1.96 seconds later, never after the deadline. So a hard deadline is possible, on these conditions:

- It is counted from the **start** of the request to the KMS. An expired key is not used, even if the KMS does not answer or another
  thread is already renewing it.
- Both the monotonic clock and the system time are checked: one of them may stand still while a virtual machine is suspended. This case was
  not tested.
- A read that took the key before the deadline may finish after it.

**Fail closed.** The words of [ADR-007](adr-007-fail-closed.md) are kept: no error is replaced with data. But while the KMS is down, some
records are readable and some are not, depending on the memory of each instance.

**Deleting a tenant by deleting its key.** The records stay readable until the deadline. With an intermediate key, writing goes on too:
in 20 deletions about 3,400 records were written "successfully" after the key was gone, and nobody can ever read them. Today such a write
fails at once.

**Audit log.** 100 reads of one record left 100 `decrypt` entries in the log of Vault without a cache and one entry with either cache.

**Memory.** Keys would live for minutes instead of one operation. They can be zeroed on eviction as today, but copies in dumps and swap
([R6](../threat-model.md#residual-risks)) become more dangerous, and protected memory would have to be discussed.

## Consequences and revisit condition

Reading or writing one record still costs a round trip to the KMS. Accepted decisions, dependencies and Native AOT are not affected.

Revisit when somebody describes a system where all of this is true:

- `MaxConcurrency`, batches and more instances have been tried, and one of the three limits [above](#when-calls-are-not-enough) remains;
- with its own number of tenants, writes and age of records, a cache removes at least four calls out of five;
- its owner accepts that revoked access works until the deadline and that the KMS log no longer shows every read.

A cloud adapter with a quota or a price per call is a reason to check this again. If the problem is repeated reads, start with the cache
of data keys: it can be turned off. An intermediate key needs a new ADR that openly changes ADR-001, ADR-013 and ADR-018, and at least:

- off by default, only for policies with `KeyTemplate`, its own intermediate keys in each instance;
- a deadline of minutes, at most 10,000 uses, a limit on the number of keys in memory, zeroing on eviction;
- a check of each new intermediate key in the KMS before the first record;
- a layout with its own version and an identifier of the key, described like Wire v1;
- counters of hits, misses, stale and evicted keys, without the tenant;
- a test that reading stops at the deadline after a change of the policy, a pause of the server and a deletion of the key.

**Not checked:** a KMS over a real network, with storage or under the load of other clients; several instances together; the calculation
against real traffic.
