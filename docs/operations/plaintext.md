[Русский](plaintext.ru.md) | **English**

# Encrypting existing data

How to start using the SDK when the storage already contains plaintext. Every step has a check and a way back, except the
last one. The application keeps working all the time.

The example is a PostgreSQL table `profiles` with `id`, `tenant_id`, `email` and `revision`. If there is no `revision` column,
add it first: `bigint NOT NULL DEFAULT 1`. If `email` may be `NULL`, keep `NULL` in both columns and add `email IS NOT NULL` to the
index and to all conditions with `email_envelope IS NULL`.

In the code below `encryptor` is `IEnvelopeEncryptor`, `store` runs the SQL shown next to it, and `Profile` is one row of the result.

## Before you start

- **Search stops working.** Every encryption gives a different result, so search, sorting, joins and unique indexes on the
  encrypted column are useless. Find such queries first. For a search by an exact value and for uniqueness there is an
  experimental [search index](search.md) (since 0.2.0), but it does not suit every field. A plain hash of an email or a phone number is easy to guess.
- **The context must be known before the write.** It includes the record id, so the application creates the id, not the
  database. The context must be the same for writing, filling and reading:

```csharp
static EncryptionContext CreateContext(Guid id, Guid tenantId) =>
    EncryptionContext.Create(tenantId, "profile.email", id.ToString());
```

- **From step 2 on, a write needs the KMS.** If the KMS does not answer, the write must fail. Do not save only the plaintext: the
  old envelope would no longer match it.
- **Find everyone who writes to the column:** other services, scripts, manual changes. Each of them must write both columns or
  stop writing.

## 1. Add a column

```sql
ALTER TABLE profiles ADD COLUMN email_envelope bytea;
```

**Check:** the current version of the application works as before. It must not depend on the set of columns, for example
through `SELECT *`.

`ALTER TABLE` needs a short exclusive lock here and in step 6. Set `lock_timeout`, so that waiting for a long transaction does
not stop all other queries.

**Way back:** drop the new column.

## 2. Write both columns

Encrypt first, then open the transaction: do not keep it open while calling the KMS.

```csharp
var envelope = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(id, tenantId), ct);
await store.UpdateAsync(id, email, envelope, ct);
```

```sql
INSERT INTO profiles (id, tenant_id, email, email_envelope, revision) VALUES ($1, $2, $3, $4, 1);
UPDATE profiles SET email = $2, email_envelope = $3, revision = revision + 1 WHERE id = $1;
```

Both columns change in one statement, so they always match. Every write increases `revision`, including changes to other
columns. If the new value depends on the old one, add `AND revision = $4` with the revision you have read, and retry on a conflict.

Reading still uses the plaintext.

> **Do not start step 3 until every instance of the previous version has stopped.** Such an instance changes only the
> plaintext and may not increase the revision. The envelope then keeps the old value, and the revision does not show it.

During the rollout both versions run together, so some envelopes may already be stale. This is harmless while nobody reads
them, and step 4 finds and fixes them.

**Check:** no processes of the previous version are left, and new and changed records have an envelope.

**Way back:** return the previous version. Envelopes become stale from that moment, so later start again from this step
and do not skip step 4.

## 3. Fill old records

An index makes the search for remaining records fast. Create it outside a transaction:

```sql
CREATE INDEX CONCURRENTLY profiles_unfilled ON profiles (id) WHERE email_envelope IS NULL;
```

The job. `EncryptBatchAsync` is available since 0.2.0; with 0.1.x call `EncryptAsync` for each record:

```csharp
async Task FillAsync(int batchSize, CancellationToken ct)
{
    while (await store.ReadUnfilledAsync(batchSize, ct) is { Count: > 0 } batch)
    {
        var results = await encryptor.EncryptBatchAsync(
            [.. batch.Select(x => new EncryptBatchItem(Encoding.UTF8.GetBytes(x.Email), CreateContext(x.Id, x.TenantId)))], ct);
        for (var i = 0; i < batch.Count; i++)
        {
            var envelope = results[i].Envelope?.ToArray() ?? throw results[i].Error!;

            // If the revision has changed, nothing is written: the application has already saved a newer value.
            await store.TryFillAsync(batch[i].Id, batch[i].Revision, envelope, ct);
        }
    }
}
```

```sql
-- ReadUnfilledAsync
SELECT id, tenant_id, email, revision, email_envelope FROM profiles
WHERE email_envelope IS NULL ORDER BY id LIMIT $1;

-- TryFillAsync
UPDATE profiles SET email_envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2;
```

- **A concurrent update is not lost.** The database compares the revision at the moment of the write. One updated row means
  success, zero means that the application was first. If the record still has no envelope, the job takes it again. At
  `REPEATABLE READ` and `SERIALIZABLE` a conflict arrives as error `40001`: read the record again.
- **The job can be stopped at any moment.** Progress is stored in the data itself: the next run takes only records without an
  envelope. Two jobs at once are safe but waste KMS calls.
- **One request to the KMS per key in a batch.** `batchSize` is at most 128 and the texts of a batch take at most 32 MiB. Requests for
  different keys go one after another. If every tenant has its own key, read records of one tenant at a time: with 128 tenants in a
  batch there are 128 requests in turn. [The numbers](../development/performance.md#one-batch-or-many-calls).
- **An error stops the job.** Records of the same batch before the failed one are saved. Run it again if `IsTransient` is `true`; otherwise fix the cause first, see
  [errors](../reference/errors.md).

**Check:** the query returns zero.

```sql
SELECT count(*) FROM profiles WHERE email_envelope IS NULL;
```

**Way back:** stop the job. Envelopes that are already written do no harm.

## 4. Check coverage

Zero records without an envelope is not enough: an envelope may be stale. Go through the **whole** table, decrypt every
envelope and compare it with the plaintext:

```csharp
async Task<int> CheckAsync(int batchSize, CancellationToken ct)
{
    var options = new ParallelOptions { MaxDegreeOfParallelism = 8, CancellationToken = ct };
    var mismatches = 0;
    var last = Guid.Empty; // Not used as a record id.
    while (await store.ReadPageAsync(last, batchSize, ct) is { Count: > 0 } page)
    {
        await Parallel.ForEachAsync(page, options, async (profile, token) =>
        {
            if (!await IsMatchAsync(profile, token))
            {
                Interlocked.Increment(ref mismatches);
                await EncryptAsync(profile, token);
            }
        });
        last = page[^1].Id;
    }

    return mismatches;
}

async Task EncryptAsync(Profile profile, CancellationToken ct)
{
    var envelope = await encryptor.EncryptAsync(
        Encoding.UTF8.GetBytes(profile.Email), CreateContext(profile.Id, profile.TenantId), ct);
    await store.TryFillAsync(profile.Id, profile.Revision, envelope, ct);
}

async Task<bool> IsMatchAsync(Profile profile, CancellationToken ct)
{
    if (profile.Envelope is null)
    {
        return false;
    }

    using var email = await encryptor.DecryptAsync(profile.Envelope, CreateContext(profile.Id, profile.TenantId), ct);
    return email.Span.SequenceEqual(Encoding.UTF8.GetBytes(profile.Email));
}
```

```sql
-- ReadPageAsync
SELECT id, tenant_id, email, revision, email_envelope FROM profiles
WHERE id > $1 ORDER BY id LIMIT $2;
```

The plaintext and the envelope are read in one query, so an update during the check does not look like a mismatch. A
mismatched record is encrypted again from the plaintext, with the same condition on the revision.

**Check:** `CheckAsync` returns zero and the query from step 3 returns zero. If mismatches were found, run the check again. If they
keep appearing, someone still writes only the plaintext: find them before going on. `AuthenticationFailed` means that the
record was changed or its context differs from the one used for writing.

Do not log the compared values. The number of mismatches is enough to decide.

**Way back:** not needed, reading still uses the plaintext. The index is no longer needed:

```sql
DROP INDEX CONCURRENTLY profiles_unfilled;
```

## 5. Read from the envelope

```sql
SELECT email_envelope FROM profiles WHERE id = $1;
```

Release a version that reads only the envelope and still writes both columns. Do not fall back to the plaintext when
decryption fails: that would hide the error until step 6.

**Check:** `keyshift.operation.duration{operation="decrypt"}` has no `outcome` other than `success`, and the application works for long enough to cover rare
operations such as monthly reports. Then run step 4 once more.

**Way back:** return the version from step 2. It reads the plaintext, which is up to date because both columns are still written. Do
not return to an older version: it would make envelopes stale.

## 6. Delete the plaintext

> **After this step there is no way back.** Before it, make sure that the KMS has [a backup](kms-backup.md) and that restoring it has been
> tested. Without the key the data is lost.

First let the database accept records without plaintext:

```sql
ALTER TABLE profiles ALTER COLUMN email DROP NOT NULL;
```

Release a version that does not mention the `email` column at all:

```sql
INSERT INTO profiles (id, tenant_id, email_envelope, revision) VALUES ($1, $2, $3, 1);
UPDATE profiles SET email_envelope = $2, revision = revision + 1 WHERE id = $1;
```

From its first write the plaintext is out of date, so reading it is no longer possible. Returning to the version from step 5 is
possible until the column is dropped.

When no instances of the version from step 5 are left, drop the column:

```sql
ALTER TABLE profiles DROP COLUMN email;
```

**Check:** the application reads and writes without errors, and the column is gone.

## What remains after deletion

Dropping the column does not erase the plaintext everywhere. It remains in:

- **the table itself:** PostgreSQL only hides the column, the bytes stay until the row is rewritten. `VACUUM FULL` rewrites the
  table but locks it completely;
- **free pages and disk blocks** that have not been overwritten yet;
- **WAL, replicas and backups:** until they expire or are deleted;
- **logs,** if the database or the application wrote query parameters, and **exports and copies** of the table in other systems.

Decide how long old backups live and who can read them. Until they are gone, encryption does not protect the data in them.

## Load on the KMS

Filling costs one KMS request per batch if all its records have the same key: about 8,000 requests for a million records in batches of
128. Every pass of the check costs one call per record, and mismatched records cost one more. A million records at 500 calls per second
take about 33 minutes for each check.

`MaxConcurrency` limits concurrent calls of one provider in one process. The job inside the application shares this limit
with user requests, so keep `MaxDegreeOfParallelism` of the check well below it. A separate process has its own limit, and the KMS receives
the sum of both. Watch the KMS latency and `LKS4001`, and lower the parallelism if they grow.
