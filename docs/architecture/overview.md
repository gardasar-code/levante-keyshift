[Русский](overview.ru.md) | **English**

# Architecture

```mermaid
flowchart TB
    app["Application"]
    subgraph core["Levante.Keyshift"]
        direction LR
        policies["Policies<br/>purpose → route"] ~~~ format["Format<br/>Wire v1"] ~~~ crypto["Crypto<br/>AES-256-GCM or ChaCha20-Poly1305"]
    end
    port(["IKeyWrappingProvider"])
    vault["Levante.Keyshift.Vault"]
    own["Your own adapter"]
    kms["Transit<br/>Vault / OpenBao"]
    app -->|"IEnvelopeEncryptor<br/>IEnvelopeMigrator"| core
    core --> port
    port --> vault
    port --> own
    vault --> kms
```

The core and the adapters depend only on `Levante.Keyshift.Abstractions` and do not know about each other.
The optional `Levante.Keyshift.Vault.StrictTls` replaces the TLS of the Transit adapter and depends on it ([ADR-017](decisions/adr-017-strict-hybrid-tls.md)).
The optional `Levante.Keyshift.EntityFrameworkCore` stands above the core: it builds the context from the model of EF Core and calls the core
in batches ([ADR-026](decisions/adr-026-ef-core.md)).

## Write

1. The policy for the `Purpose` checks the tenant and the size, then yields the single write route.
2. A data key is created. The KMS returns its wrapped form.
3. The data is encrypted with the algorithm of the route, AES-256-GCM by default. The AAD contains the version, the algorithm and the context.
4. The route, the wrapped key, the ciphertext and `key_commitment` are written to the container.

## Read

1. The container is parsed strictly and the route is checked against the policy. No network calls happen before this point.
2. The KMS unwraps the data key.
3. `key_commitment` and the tag are verified. Only after that does the calling code receive the data.

Encrypting or decrypting one record makes one KMS call; [a batch](#many-records-at-once) needs fewer. Each operation works with one policy snapshot. Data keys are not cached.

## Many records at once

```csharp
using var batch = await encryptor.DecryptBatchAsync(
    [.. rows.Select(x => new EnvelopeBatchItem(x.Envelope, CreateContext(x)))], ct);
for (var i = 0; i < batch.Count; i++)
{
    var item = batch[i];
    if (item.IsSuccess)
    {
        Use(rows[i], item.Plaintext.Span);
    }
    else
    {
        logger.LogWarning("Record {Id} was not read: {Code}", rows[i].Id, item.Error.Code);
    }
}
```

- Records with the same KMS and key go in one request. Each of them still has its own data key and context.
- One damaged record does not hide the others. **Check every result:** the call itself does not throw for a failed record, even when
  the KMS is unavailable.
- `EncryptBatchAsync` (since 0.2.0) writes many records the same way: every result has either `Envelope` or `Error`. Repeat only the failed ones.
- Limits: 128 records and 32 MiB in one batch, of envelopes or, when encrypting, of data. All decrypted data stays in memory until the batch is disposed.
- A provider without batch support gets the calls one by one. This works, but gives no gain; neither does a batch of one record.
  [The numbers](../development/performance.md#one-batch-or-many-calls).
- Moving records to another KMS works the same way: [migration](../operations/migration.md#many-records-in-one-batch).

## Search by an exact value

`ISearchIndexer` (experimental, since 0.2.0) calculates 32 bytes that are the same for equal values of one tenant and purpose. The
application stores them next to the envelope, and the database searches them and keeps them unique. The core hashes the value with its
context, the KMS calculates an HMAC of the hash with a separate key. Nothing is cached, and Wire v1 does not change. When to use it and how
to replace the key: [search on an encrypted field](../operations/search.md).

## Policy change

A configuration change builds a complete new snapshot and swaps the reference. If the new snapshot contains an error,
the previous snapshot stays in effect, and the rejection is recorded in the log and in the `keyshift.policy.reloads` metric.

## Your own adapter

A complete example with tests and step-by-step instructions: [Samples.CustomAdapter](../../samples/Samples.CustomAdapter/README.md).

Implement `IKeyWrappingProvider`, register it as a singleton, and run
`KeyWrappingProviderContract.VerifyAllAsync` in your tests. The core does not trust the adapter: it checks response sizes and turns
unexpected exceptions into `KeyProviderException`.

If the adapter declares `ProviderCapabilities.Rewrap`, also call `VerifyRewrapAsync` with a function that rotates the key in your
KMS. `VerifyAllAsync` cannot rotate the key itself, so it does not notice an adapter that loses the data key during a
rotation or keeps writing new records with the old version. If the encryption of your KMS needs a new nonce for each wrap, call
`VerifyWrapIsRandomizedAsync`. To call the adapter directly in your own tests, create data keys with `TestSecretKey`. The check of new
records, `VerifyWrapIsRandomizedAsync` and `TestSecretKey` are available since 0.2.0.

If the adapter knows its keys without a network call, also implement `IKeyRouteValidator`: a policy with an unknown key is then
rejected before it replaces the working one (ADR-016).

If the KMS accepts many keys in one request, implement `IBatchKeyWrappingProvider` and declare `ProviderCapabilities.Batch`
(ADR-018). If the KMS can calculate an HMAC, `IIndexKeyProvider` and `ProviderCapabilities.SearchIndex` add
[search indexes](../operations/search.md#tests) (ADR-029). A wrapper around another provider must forward these interfaces too.
