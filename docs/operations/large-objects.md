[Русский](large-objects.ru.md) | **English**

# Objects larger than 16 MiB

One record holds up to 16 MiB, and the whole record is in memory. A larger file is cut into ordinary records, **parts**, and one more record,
the **manifest**, says which parts make up the object. The packages have no API for this: copy the code from
[Samples.LargeObjects](../../samples/Samples.LargeObjects/README.md) into your application. Why there is no separate format:
[ADR-028](../architecture/decisions/adr-028-large-objects.md).

## When to use it

| What you have | What to do |
|---|---|
| Objects up to 16 MiB that fit in memory | One ordinary record, without parts |
| Files of tenants from 16 MiB to a few GiB | Parts and a manifest, as described here |
| A file with no tenant or object, such as a database dump | [age](https://age-encryption.org): one key for the whole file |
| Terabytes, and the KMS key has to be rotated often | Look at the [cost of a rotation](#rotating-a-key-or-changing-the-kms) first |

## The records

| Record | `Purpose` | `ResourceId` | Content |
|---|---|---|---|
| Manifest | `document-manifest` | `{object}` | `version`: a new random GUID for every write; `length` of the object; `partSize` |
| Part `i`, from 0 | `document-part` | `{object}/{version}/{i}` | The next `partSize` bytes; the last part may be shorter |

- **`{object}` is a GUID.** If your identifier is a string, it must not contain `/`: otherwise two different objects may get the same context.
  With both parts of the context added it must fit in 256 bytes.
- **The number of parts follows from `length` and `partSize`.** Do not store it separately and do not count the files in the storage:
  the storage may have lost some.
- **The place of a part is in its context.** A part that was moved, repeated, taken from another object or from an older version is not
  decrypted.
- **Both purposes need a policy**, with the same routes:

  ```json
  "Policies": [
    { "Purpose": "document-manifest", "Write": { "ProviderId": "vault-a", "KeyId": "document-key" } },
    { "Purpose": "document-part", "Write": { "ProviderId": "vault-a", "KeyId": "document-key" } }
  ]
  ```

**Size of a part.** 1 MiB is a good start. Larger parts mean fewer records and fewer keys, smaller ones mean less to decrypt for a short range.
The size is in the manifest, so you can change it for new objects, and old ones stay readable. It cannot exceed `MaxPlaintextSize` of the policy.

## Where to keep them

Keep the parts in an object storage or on a disk, and **the manifest in the database**, in the row about the file. Then the row changes
in one transaction, and two simultaneous writes are resolved by its revision. The sample keeps the manifest in a file next to the parts:
there the last write wins.

## Writing

1. Create a new `version`.
2. Encrypt the parts and store them. The sample takes 8 parts of 1 MiB at once with `EncryptBatchAsync` (since 0.2.0): that is one request
   to the KMS if the adapter supports batches, as the one for Vault does.
3. **Store the manifest last**, when every part is safely stored.

Until step 3 readers get the previous version. If the write fails or the application stops, the new parts remain in the storage without a manifest and
harm nobody.

**Never write over the parts of an existing version** when the data changes, even if only one byte is different. A reader could get a mix of
the old and the new data, and nothing would show it.

## Reading

1. Decrypt the manifest. It alone says which version and how many parts there are.
2. Read the parts in order. Refuse the object if a part is missing, is not decrypted, or has a wrong length.
3. Pass each part on only after it is decrypted.

> **Use the result only after the last part.** The bytes passed on earlier are genuine, but an error may come later, and what you have then is
> only the beginning. Write to a temporary file and rename it at the end. In an HTTP response, send `Content-Length` and
> abort the connection on an error: do not end it as usual.

**A range.** Decrypt only the parts it touches: the first one is `offset / partSize`. This proves that these bytes are genuine and in their place, but not that the
rest of the object exists.

**The storage may return anything.** Check the size of a file before reading it into memory. The largest possible one is
`GetMaxEnvelopeSize(partSize)`.

## Deleting

**Old versions.** A background job deletes the versions that the manifest does not name. Count the waiting time **from the moment a version was
replaced**, not from the moment it was written: a file may be a year old, but replaced a second ago, and somebody may be reading it right now.

- With the manifest in a database, write the replaced version and the time to a table in the same transaction, and let the job go by this table.
- The sample has no such table. It deletes nothing until the current manifest is old enough. If an object changes more often than that, its old
  versions pile up.
- Wait longer than the longest write or read takes, **and not less than the backups of the database are kept**. A manifest from
  yesterday's backup needs yesterday's parts. Back up the parts together with the manifests.

**Failed writes** leave parts that no manifest names. The same job deletes them when they are old enough. If it was the very first
write, there is no manifest at all. The job must not delete anything on this ground alone: the manifest may have been lost and may come back from a backup. Therefore
create a row with the state "uploading" before the first part, and delete by it.

**The object.** A write or a migration that runs at the same time can bring back a deleted object or its parts, so:

1. Mark the object as deleted in the database. A write must save its manifest only if there is no such mark and the revision has not changed.
2. Wait until the running writes and the migration of this object end.
3. Delete the manifest, then all versions. If the deletion was interrupted, repeat it.

**All data of a tenant:** [by deleting its key](tenant-deletion.md), if the tenant has its own.

## Rotating a key or changing the KMS

The wrapped key is inside every part. So [a migration](migration.md) **reads and writes all data again**, although it does not
re-encrypt it, and calls the KMS for every part:

| 10,000 objects of 500 MiB, parts of 1 MiB | |
|---|---|
| Records | 5 million parts and 10,000 manifests |
| Read and written | About 5 TB each |
| Moving to another KMS, batches of 8 | 3 requests per batch, about 1.9 million |
| A new version of the same key | The KMS is called for each record separately: `MigrateBatchAsync` does not join these calls |

Parts and manifests are migrated like any other records. A manifest is replaced only if its revision has not changed. A part may be replaced without this
check: its version never gets other data, so both envelopes are correct. Do not create a part that no longer exists. The new envelope must replace the old one at once, without a
moment when the file is incomplete.

The migration is finished when it has gone over the parts of **all** versions that you may still need, not only the current ones.

## What this does not give

| What is missing | What to do |
|---|---|
| Protection from a rollback | An old manifest with its old parts is valid, [as any old record](../architecture/threat-model.md). Keep the revision separately if this matters |
| Proof of the author | Whoever has `encrypt` on the key can create a manifest and parts. There is [no signature](security.md#limits) |
| A hidden size | The number and the size of the files show the size of the object |
| Reading without the KMS | Every batch of parts needs it. If it becomes unavailable in the middle, the read fails |

## What was checked

The tests of the sample run with an in-memory KMS and files on Linux, Windows and macOS. They check that a missing, moved, repeated or old part, a
part in place of the manifest and a manifest of another object or tenant are refused, and that an object of 200 MiB is written and read with 64 MiB of
managed memory. Real object storages, their limits and objects larger than 300 MiB **were not checked**.
