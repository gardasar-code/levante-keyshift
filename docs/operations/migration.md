[Русский](migration.ru.md) | **English**

# Migration

## Another KMS or another key

1. Add the new route to `Read` **on all instances**. Writes still go to the old one.
2. Make the new route `Write` and keep **both** routes in `Read`. New records go to the new KMS.
3. Start the background migration.
4. Wait until `keyshift.operation.duration{route="read"}` stops growing, and check the storage and backups.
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

## Key rotation within one KMS

Old records can be read without migration. To disable the old version, run the migration with `EnableRewrap = true`, and
then raise `min_decryption_version`.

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

| Result | What changed |
|---|---|
| `Unchanged` | Nothing; no need to save |
| `Rewrapped` | Route and wrapping. The data is byte-for-byte the same |
| `Reencrypted` | Reserved for an algorithm change; V1 does not return it |

When moving to another route, the data is first verified in full: a corrupted record is not moved. When rotating on the same
route, only the wrapping is verified.

The new wrapped key is unwrapped and compared with the record before the result is returned. If it does not match, the call fails
with `ProviderRejected` and the previous record stays readable. So the migration role needs `decrypt` on the new key as well, and
each moved record costs one more KMS call.

Exception: when no key of the provider has `ContextBinding`, Transit rewraps on its side and the data key does not leave the
KMS. The new wrapped key is not verified then, so keep the previous record or a backup until the new one has been read.

Migration does not revoke access. Anyone who kept the old record and access to the old key will still be able to read it. If the data key may
have leaked, decrypt the record and encrypt it again via `IEnvelopeEncryptor`.
