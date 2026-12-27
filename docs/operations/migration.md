[Русский](migration.ru.md) | **English**

# Migration

If the storage still contains plaintext, start with [encrypting existing data](plaintext.md).

## Another KMS or another key

If a policy has `Indexes` on the old KMS, [replace the index key](search.md#replacing-the-key) first: the migration does not move it, and
without the old KMS writes and searches would stop.

1. Add the new route to `Read` **on all instances**. Writes still go to the old one.
2. Make the new route `Write` and keep **both** routes in `Read`. New records go to the new KMS.
3. Start the background migration.
4. Make sure that nothing is left on the old route: [how to check](#is-the-migration-finished).
5. Remove the old route from `Read`, then revoke the permissions on the old key.

> **Do not delete the old key while backups with its wrappings exist.** There will be nothing to restore such records with.

The policy at steps 2–4, moving from `vault-a` to `openbao-b`:

```json
"Write": { "ProviderId": "openbao-b", "KeyId": "profile-key" },
"Read": [
  { "ProviderId": "vault-a", "KeyId": "profile-key" },
  { "ProviderId": "openbao-b", "KeyId": "profile-key" }
]
```

The write route is readable without `Read` too, so the last line looks redundant. It is needed for rollback: without it,
migrated records stop being readable as soon as `Write` is restored.

### Rollback at steps 2–4

1. Stop the background migration. With the previous `Write` the same job moves records back.
2. Check that the old KMS accepts writes: it is available and the token still has `encrypt` on the old key.
3. Make sure the new route is in `Read` on all instances, then restore the previous `Write`.
4. Keep the new route in `Read`. To retire it, start the job again: it returns the records to the old route. Then follow
   steps 4 and 5 above for the new route.

If migrated records fail with `PolicyViolation` after a rollback, the new route is missing from `Read`. The data is intact:
add the route and they are readable again.

> **Rollback does not help to read records of an unavailable KMS.** It only changes where new records are written. A record
> is read only through the KMS that wrapped its key, and the SDK does not try another one.

### Is the migration finished

The answer is in the storage, not in the metrics. All of these must be true:

1. The job has gone over **every** record, and a second full pass returned only `Unchanged`. In the metrics of the job
   `keyshift.migrations` with `action` `rewrapped` or `reencrypted` did not grow during that pass, and the count of
   `keyshift.operation.duration{operation="migrate"}` grew only with `outcome="success"`. For batches look at
   `keyshift.batch.records{operation="migrate_batch"}` instead. A record that failed is not moved.
   To see how many records are left before the pass, read their routes with `EnvelopeFormat.ReadUnverifiedRoute`: it needs neither the KMS nor
   the context. The route is not authenticated, so this is a count and not a proof: only the pass checks the records.
2. Backups that you may still restore have been dealt with: either they are kept together with the old key and its route, or
   they have expired. Restore one to a test environment and read records from it.
3. As an additional signal, the **count** of `keyshift.operation.duration{operation="decrypt", route="read"}` did not grow over
   a period in which your data is normally read, nor did `keyshift.batch.records{operation="decrypt_batch", route="read"}`. This means
   something only if reads in general were growing: otherwise the application may have simply stopped reading. A query that tells these
   cases apart is in [telemetry.md](../reference/telemetry.md#zero-or-no-data). By itself this proves nothing: records that nobody reads
   do not show up.

## Key rotation within one KMS

Old records can be read without migration. To disable the old version:

1. Run the migration with `EnableRewrap = true`.
2. Run it over **every** record again with the same setting. This full pass must return only `Unchanged`, without failures.
3. Find the copies outside the main database: queues, files, exports, replicas and backups. Neither the pass nor the count below sees
   them. Move them too, or make sure that nobody needs them.
4. Raise `min_decryption_version`. Every copy with an older version then becomes unreadable.

> **With `EnableRewrap = false` the job always returns `Unchanged`** for the current route, whatever the key version is. Such a
> pass proves nothing. `route` does not help either: during rotation it is always `write`.

### Count the records by key version

The migrator calls the KMS even for a record that is already up to date. To see how many old records are left, and to send only them to the
job, read the version from the record itself (since 0.2.0). This needs neither the KMS nor the context:

```csharp
var isOld = !VaultTransitCiphertext.TryReadUnverifiedKeyVersion(
        EnvelopeFormat.ReadUnverifiedWrappedKey(record.Envelope), out var version)
    || version < latest;
```

- **`latest` is the current version**, `latest_version` of the key. An operator reads it: the application does not need this right and
  should not have it.

  ```bash
  vault read -field=latest_version transit/keys/profile-key
  ```

- **A version that was not read means "old".** It may be a record of another KMS: let the migrator decide. A damaged envelope, or one of a
  newer format, makes `ReadUnverifiedWrappedKey` throw `EnvelopeFormatException`: catch it for each record and count the record as old.
- **A version above `latest`** means that the key was rotated after you read `latest`. Read it again. If the version is still above, the record is
  lost: the KMS was [restored from an old snapshot](kms-backup.md).
- **Compare versions only within one route** from `EnvelopeFormat.ReadUnverifiedRoute`. With `KeyTemplate` every tenant has its own key and its own
  version numbers.
- **The count is not a proof.** The version is not authenticated: a record with a changed number looks up to date and is skipped. Only the full pass of
  step 2, without this selection, shows that `min_decryption_version` may be raised.
- Do not log the wrapped key.

## Background job

```csharp
while (true)
{
    var record = await store.ReadAsync(id, ct);
    var result = await migrator.MigrateAsync(record.Envelope, context, ct);
    if (result.Action == MigrationAction.Unchanged
        || await store.TryReplaceAsync(id, record.Revision, result.Envelope, ct))
    {
        break;
    }
}
```

`TryReplaceAsync` must compare the revision in the storage itself, for example in PostgreSQL:

```sql
UPDATE records SET envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2
```

One updated row means success, zero means a conflict. The application must increase the revision on every write too. At
`REPEATABLE READ` and `SERIALIZABLE` a conflict arrives as error `40001` instead: roll back and read the record again. Do not
keep a transaction open while calling the KMS.

An unconditional write will overwrite a change made during the migration. If the process crashes before saving, the previous record stays intact; just retry.

### Many records in one batch

For a large table, move the records in batches of up to 128. The KMS gets three requests per batch instead of three per record:

```csharp
var records = await store.ReadPageAsync(lastId, EnvelopeBatch.MaxCount, ct);
var results = await migrator.MigrateBatchAsync(
    [.. records.Select(x => new EnvelopeBatchItem(x.Envelope, CreateContext(x)))], ct);
for (var i = 0; i < results.Count; i++)
{
    var (record, item) = (records[i], results[i]);
    if (!item.IsSuccess)
    {
        failed.Add(record.Id, item.Error.Code);
    }
    else if (item.Result.Value.Action != MigrationAction.Unchanged
        && !await store.TryReplaceAsync(record.Id, record.Revision, item.Result.Value.Envelope, ct))
    {
        conflicts.Add(record.Id);
    }
}
```

- The call does not throw for a failed record, so handle `Error` of each one. Repeat only the failed records and the conflicts, for
  example with the loop above. If the KMS is unavailable, every record has an error with `IsTransient`: pause the job.
- All the checks described below stay: each record is verified before the move, and each new wrapping at the target.
- A batch takes longer than one record, so conflicts with other writes are more likely.
- Key rotation within one KMS gains nothing from batches: rewrapping is done one record at a time.

A complete job with conflicts, damaged records and pauses is in the [web sample](../../samples/Samples.WebDemo/README.md).

| Result | What changed |
|---|---|
| `Unchanged` | Nothing; no need to save |
| `Rewrapped` | Route and wrapping. The data is byte-for-byte the same |
| `Reencrypted` | Everything: the write route has another `AlgorithmId`, so the data is encrypted again with a new data key |

When moving to another route, the data is first verified in full: a corrupted record is not moved. When rotating on the same
route, only the wrapping is verified.

The new wrapped key is unwrapped and compared with the record before the result is returned. If it does not match, the call fails
with `ProviderRejected` and the previous record stays readable. So the migration role needs `decrypt` on the new key as well, and
each moved record costs one more KMS call.

Exception: when no key of the provider has `ContextBinding`, Transit rewraps on its side and the data key does not leave the
KMS. The new wrapped key is not verified then, so keep the previous record or a backup until the new one has been read.

Migration does not revoke access. Anyone who kept the old record and access to the old key will still be able to read it. If the data key may
have leaked, decrypt the record and encrypt it again via `IEnvelopeEncryptor`.
