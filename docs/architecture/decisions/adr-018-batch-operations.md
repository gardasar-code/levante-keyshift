[Русский](adr-018-batch-operations.ru.md) | **English**

# ADR-018. Batch operations

Status: proposed, [#61](https://github.com/gardasar-code/levante-keyshift/issues/61).

## Context

Moving a record to another KMS takes three calls, and reading 100 records takes 100: data keys are not cached. Transit accepts several items in one request. `ProviderCapabilities.Batch` is reserved, and the core does not use it. The gain has not been measured.

On Vault 2.2.2 and OpenBao 2.7.4 the HTTP status does not show the result. A partly failed `decrypt` returns 400 with valid items. A failed item in `rewrap` returns 200. An item with `error` also contains an empty `plaintext`. These versions have no request that creates several data keys at once.

## Decision

1. **Measure before the API,** separately for migration and for reading many records. Compare batches with parallel single calls at realistic network latency. A scenario without a clear gain gets no API; without a gain in both this ADR is rejected.
2. If there is a gain: an optional interface next to `IKeyWrappingProvider` for providers with `Batch`, and separate batch methods for the scenarios with a gain. Single operations do not change, and the SDK never collects them into batches by itself.
3. The result is reported per item. Success is only an item without `error`, in its place and with its `reference`. The batch as a whole fails if items are missing, repeated or unexpected.
4. Every item has its own data key and context binding; data keys are still not cached. Every new wrapping is verified at the target, as in single migration. For bound keys the server-side `rewrap` is still not used (ADR-013).
5. The number of items and bytes is limited. A batch is not retried after a partial success: the caller repeats only the failed records.

## Alternatives

- **Parallel single calls.** Available today, up to `MaxConcurrency`. The baseline for the measurement.
- **Automatic batching of single calls.** Adds latency and mixes tenants and cancellation in one request.
- **Batches inside the adapter without a public API.** Impossible: the port accepts one key per call.

## Consequences and revisit condition

More data keys are in memory at once, and one failed request affects several records. Third-party adapters are not required to support batches.

Revisit when the background worker of V2 is designed: it is the main consumer of batch migration.
