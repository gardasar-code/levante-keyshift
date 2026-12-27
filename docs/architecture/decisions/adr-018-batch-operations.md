[Русский](adr-018-batch-operations.ru.md) | **English**

# ADR-018. Batch operations

Status: accepted, [#61](https://github.com/gardasar-code/levante-keyshift/issues/61). Batch encryption added in
[#149](https://github.com/gardasar-code/levante-keyshift/issues/149).

## Context

Moving a record to another KMS takes three calls, and reading 100 records takes 100: data keys are not cached. Transit accepts
several items in one request.

The gain was [measured](../../development/performance.md#one-batch-or-many-calls) with a prototype before the decision and again
with the finished API. For one record there is none. With 8 callers, groups of 32 records are 4–10 times faster than parallel
single calls, groups of 128 are 12–15 times faster. This holds both for reading and for moving to another KMS.

On Vault 2.2.2 and OpenBao 2.7.4 the HTTP status does not show the result. A partly failed `decrypt` returns 400 with valid
items. A failed item in `rewrap` returns 200. An item with `error` also contains an empty `plaintext`. These versions have no
request that creates several data keys at once.

## Decision

1. Batches exist only for the measured scenarios: `DecryptBatchAsync`, `MigrateBatchAsync` and, since 0.2.0, `EncryptBatchAsync`:
   its gain was [measured](../../development/performance.md#one-batch-or-many-calls) later and is the same, 11–15 times for 8 callers
   with groups of 128. Single operations do not change, and the SDK never collects them into batches by itself. Rotation within one
   key is still done record by record: it was not measured.
2. A provider supports batches through the optional interface `IBatchKeyWrappingProvider` and the `Batch` capability. Without them
   the core makes the calls one by one, so a batch works with any provider.
3. One request holds one provider, key and namespace. The core groups the records of a batch by route.
4. The result is reported per record: the data or an error. Success is only an item without `error`, in its place and with its
   `reference`. If items are missing, repeated or unexpected, every record of that request fails.
5. Every record has its own data key and context binding; data keys are still not cached. In migration every new wrapping is verified at
   the target, as for a single record. Encryption does not verify it, as a single write does not
   ([R2](../threat-model.md)): it relies on the adapter to return the keys in the order of the request, which the contract tests check. For bound keys the server-side `rewrap` is still not used (ADR-013).
6. A batch has at most 128 records and 32 MiB of envelopes, or of data when encrypting. It is not retried after a partial success: the caller repeats only the
   failed records.

## Alternatives

- **Parallel single calls.** Need no new API. With a round trip of 12 ms, `MaxConcurrency = 256` gives 2–3 times more than the
  default, a batch 14–15 times.
- **Automatic batching of single calls.** Adds latency and mixes tenants and cancellation in one request.
- **Batches inside the adapter without a public API.** Impossible: the port accepts one key per call.

## Consequences and revisit condition

More data keys and plaintext are in memory at once. One failed request affects up to 128 records. In the KMS audit log a batch is
one entry. Third-party adapters are not required to support batches.

Revisit when the background worker of V2 is designed: it is the main consumer of batch migration.
