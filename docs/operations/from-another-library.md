[Русский](from-another-library.ru.md) | **English**

# Moving from F23, Asherah or Vellum

How to move records from another library of envelope encryption for .NET, F23.EnvelopeEncryption, GoDaddy Asherah or Vellum, without
stopping the application. `IEnvelopeMigrator` does not help here: it reads only records of Keyshift. The old library reads the record,
Keyshift encrypts it again.

| Library | Version checked | Released | Keep until the end of the move |
|---|---|---|---|
| [F23.EnvelopeEncryption](#f23envelopeencryption) | 0.4.1 | 4 April 2024 | Every used version of the key in Key Vault |
| [GoDaddy.Asherah.AppEncryption](#asherah) | 0.12.0 | 6 December 2026 | The metastore, the KMS key, `productId`, `serviceId` and partition ids |
| [Vellum.Core](#vellum) (`OkaySire/vellum`) | 0.4.2 | 28 September 2026 | All fields of the envelope, the key table and the Transit key |

The facts about the libraries were checked on 27 December 2026. Other versions may behave differently.

## The order

The steps are the same as in [encrypting existing data](plaintext.md), with the old record in place of the plaintext. That page has the
SQL, the checks and the way back of every step. Here is only what differs.

The example is a table `documents` with `id`, `tenant_id`, `revision` and the columns of the old library.

1. **[Add a column](plaintext.md#1-add-a-column)** `text_envelope bytea` for the record of Keyshift. Do not reuse the old column.
2. **[Write both](plaintext.md#2-write-both-columns).** Encrypt the new value with both libraries and save both records in one `UPDATE` that
   increases `revision`. Reading still uses the old record. Wait until every instance of the previous version has stopped.
3. **[Move old records](#the-job)** in the background: read with the old library, encrypt with Keyshift, save if the revision is the same.
4. **[Compare](#comparing)** both records for the whole table.
5. **[Read the new record](plaintext.md#5-read-from-the-envelope)** and still write both. Do not fall back to the old record on an error.
6. **[Delete the old data](#deleting-the-old-data).** After this there is no way back.

Before you start:

- **Choose the [context](context.md).** `TenantId` and `ResourceId` come from your own table, not from the old record.
- **Create a new KMS key for Keyshift,** even if the KMS stays the same.
- **From step 2 to step 5 a write needs both KMSs.** If one of them does not answer, the write must fail.

## The job

`ReadOldAsync` is the only part that depends on the library, see below. `encryptor` is `IEnvelopeEncryptor`, `store` runs the SQL, and
`Document` is one row.

```csharp
static EncryptionContext CreateContext(Guid id, Guid tenantId) =>
    EncryptionContext.Create(tenantId, "document.text", id.ToString());

async Task<List<Guid>> MoveAsync(int batchSize, int maxSkipped, CancellationToken ct)
{
    var skipped = new List<Guid>();
    var last = Guid.Empty; // Not used as a record id.
    while (await store.ReadUnmovedAsync(last, batchSize, ct) is { Count: > 0 } batch)
    {
        foreach (var document in batch)
        {
            byte[] text;
            try
            {
                text = await ReadOldAsync(document, ct);
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                skipped.Add(document.Id);
                if (skipped.Count > maxSkipped)
                {
                    throw new InvalidOperationException("Too many unreadable records: check the old KMS and key storage.", e);
                }

                continue;
            }

            var envelope = await encryptor.EncryptAsync(text, CreateContext(document.Id, document.TenantId), ct);

            // If the revision has changed, nothing is written: the application has already saved a newer value.
            await store.TryMoveAsync(document.Id, document.Revision, envelope, ct);
        }

        last = batch[^1].Id;
    }

    return skipped;
}
```

```sql
-- ReadUnmovedAsync, with the columns of the old library added to the list
SELECT id, tenant_id, revision, text_envelope FROM documents
WHERE text_envelope IS NULL AND id > $1 ORDER BY id LIMIT $2;

-- TryMoveAsync
UPDATE documents SET text_envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2;
```

- **An unreadable record is not moved.** The job returns its id and goes on. Find out the reason for each: restore the record from a
  backup, or decide with its owner that it is lost. Until then do not drop the old columns.
- **An unavailable KMS looks the same as a damaged record.** That is why the job stops when more than `maxSkipped` records fail. Start
  with a small number.
- **An error of Keyshift stops the job.** Records that are already saved stay moved. Run it again if `IsTransient` is `true`; otherwise see
  [errors](../reference/errors.md).
- **Run the job again until only the skipped records are left.** A record whose revision changed during the move may still have no
  envelope, and the next run takes it.

```sql
SELECT count(*) FROM documents WHERE text_envelope IS NULL;
```

## Comparing

Go through the whole table as in [step 4](plaintext.md#4-check-coverage), but compare with the text from the old library:

```csharp
async Task<bool> IsMatchAsync(Document document, CancellationToken ct)
{
    if (document.Envelope is null)
    {
        return false;
    }

    var old = await ReadOldAsync(document, ct);
    using var text = await encryptor.DecryptAsync(document.Envelope, CreateContext(document.Id, document.TenantId), ct);
    return text.Span.SequenceEqual(old);
}
```

Encrypt a mismatched record again from the old one, with the same condition on the revision. A match proves that the move was
exact. It does not prove that the old record was right: see [F23](#f23envelopeencryption) and [Vellum](#vellum).

## Deleting the old data

First stop writing the old record, then drop its columns, as in [step 6](plaintext.md#6-delete-the-plaintext). The keys come last:

- **The old keys are needed as long as you may restore a backup** made before the columns were dropped. Without them the old records in
  it cannot be read.
- **When such backups have expired,** delete the old keys, the key tables and the packages of the old library. If the keys are
  used by other applications or tables, move those first.
- Until then whoever has a backup and access to the old key can read the old data.

## F23.EnvelopeEncryption

```csharp
async Task<byte[]> ReadOldAsync(Document document, CancellationToken ct)
{
    var old = document.Old;
    var record = new EncryptedKeyAndValue(
        new EncryptedKey(old.KeyId, old.Key, old.Algorithm), new EncryptedValue(old.Iv, old.Ciphertext));
    return Encoding.UTF8.GetBytes(await f23.DecryptContentStringAsync(record, ct));
}
```

- **Successful decryption does not prove that the record is intact.** The text is encrypted with AES-CBC without authentication. A changed
  record may give a different text without an error, and Keyshift will then protect that text as if it were right. Check what can be
  checked before the move: the format of the value, a checksum or a copy in another system.
- **The old key is needed until the last record and the last backup.** `KeyId` holds the version of the key in Key Vault, so after a
  rotation the previous versions are needed too.
- The code above is for text. For binary data written with `IContentEncryptionService`, decrypt the key with
  `IContentKeyEncryptionService` and the data with `DecryptContent`.

## Asherah

```csharp
async Task<byte[]> ReadOldAsync(Document document, CancellationToken ct)
{
    using var session = sessions.GetSessionBytes(document.Old.PartitionId);
    return await session.DecryptAsync(document.Old.Record);
}
```

- **Do not change or delete anything the keys depend on:** the metastore, the KMS key, `productId`, `serviceId` and the partition id. If
  any name differs or the metastore has no key, reading fails with `MetadataMissingException`.
- **A partition is not a `TenantId`.** A partition id is any string, for example a user or a shop. `TenantId` is a permanent `Guid` of
  the customer. How to get it from a string: [tenants with string identifiers](context.md#tenants-with-string-identifiers).
- If the partition id is calculated and not stored, keep that rule in the code of the job.

## Vellum

```csharp
Task<byte[]> ReadOldAsync(Document document, CancellationToken ct)
{
    var old = document.Old;
    var record = new EncryptedPayload(
        old.Ciphertext, old.Nonce, new WrappedKey(old.WrappedDek, old.ProviderVersion), old.KeyId, old.FormatVersion);
    return vellum.DecryptAsync(record, $"tenant:{document.TenantId}", ct); // The scope used for writing.
}
```

- **Pass all fields, including `KeyId` and `FormatVersion`.** Without `FormatVersion` the constructor takes format 1, and a record of
  format 2 cannot be read.
- **Records of format 1 are not bound to their `scope`.** They can be read with the scope of another tenant, so successful decryption does
  not prove whose record it is. Take the owner from your own database. If a record may have ended up in a wrong row, check that before the
  move: afterwards it belongs to the owner of the row. A record of format 2 cannot be read with another scope.
- **Keep the key table and the Transit key until the end.** Since 0.4.0 the key is looked up in the table by `KeyId` first, and the
  copy in the record is used only if that fails. The copy may be out of date.
- **Create a separate Transit key for Keyshift,** even in the same Vault. Then permissions and `min_decryption_version` of the two keys change
  independently. Do not raise `min_decryption_version` of the old key during the move. [Key setup](vault.md#key).

## What was checked

With the real packages of the versions above, on .NET 10 and .NET 11, `tests/Tests.OtherLibraries`:

- for each library: old records are read, moved and read by Keyshift; an update during the move is not lost; a stale record is found; the
  job stops when too many records are unreadable;
- a damaged record of Asherah and Vellum is not moved, the others are;
- a changed record of F23 is moved with a changed text, as warned above;
- what each library needs for reading: the key version of F23, the names and the metastore of Asherah, `KeyId`, `FormatVersion` and the scope
  of Vellum.

The table in these tests is in memory. Concurrent updates in PostgreSQL are checked for the job of
[encrypting existing data](plaintext.md), which has the same condition on the revision.

**Not verified:** the SQL of this page in a real database; Azure Key Vault, AWS KMS and Vault behind the old libraries, and their key tables:
the tests use keys in memory. The newer package `GoDaddy.Asherah.Encryption`, binary data and streams of F23, and moving a large table were
not checked either.
