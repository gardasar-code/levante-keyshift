[Русский](adr-026-ef-core.ru.md) | **English**

# ADR-026. Entity properties in EF Core

Status: accepted, [#148](https://github.com/gardasar-code/levante-keyshift/issues/148).

## Context

Applications often store fields through EF Core. With Keyshift they write by hand what the [web
sample](../../../samples/Samples.WebDemo/README.md) writes with SQL: the context of every record, the batches, the check that the
id is known, the rule that the KMS is not called inside a transaction. A mistake in any of these costs data or makes one KMS call
per row.

Transparent encryption, where a property simply contains plaintext, does not fit Keyshift. EF Core creates entities in synchronous
code. The request for asynchronous materialization was [closed as not planned](https://github.com/dotnet/efcore/issues/29046). A
value converter is synchronous too and gets one value without the entity. EF Core 12 will [give it the
`DbContext`](https://github.com/dotnet/efcore/pull/39893), but not the entity.

Is there a need? Nobody has asked for it in our issues. Outside there is an indirect sign:
[EntityFrameworkCore.DataEncryption](https://www.nuget.org/packages/EntityFrameworkCore.DataEncryption), which encrypts properties
with one AES key, has 3.7 million downloads. Downloads are not users. Packages with a key per value exist too, for example
[EfCore.EncryptedProperties](https://www.nuget.org/packages/EfCore.EncryptedProperties). By its description it reads transparently
and caches and preloads intermediate keys. So the place is not empty, and what we can add is the binding of every record to its
tenant and id, and one KMS call per page without keys kept in memory. Checked on 27 December 2026 by the descriptions of the
packages, not by their code.

## Decision

**Go, but only for the explicit variant:** a separate package `Levante.Keyshift.EntityFrameworkCore`, first as a preview. **No-go
for transparent encryption** by interceptors or value converters.

1. **The mapped property is the envelope**, a `byte[]`. EF Core never sees plaintext, so neither do its change tracker, its log
   and its queries.
2. **A helper encrypts and decrypts lists of entities** with `EncryptBatchAsync` and `DecryptBatchAsync`. It splits a list by the
   limits of `EnvelopeBatch`, 128 records and 32 MiB. The plaintext is returned in an object that is disposed, not in the entity.
3. **The model says what goes into the context**: the purpose, the tenant property and the primary key. Reading and writing cannot
   disagree.
4. **The caller always passes the tenant.** The helper compares it with the entity before the KMS call and never takes it from the
   row alone. Otherwise a query without a tenant filter would decrypt the data of others: in the prototype it read 5 rows of 5.
5. **`SaveChanges` does not call the KMS.** The package has no interceptor that has to be registered and can be forgotten. Its
   local checks are part of the model.

### Public API, a sketch

```csharp
// Model. Envelope is byte[]?, TenantId is Guid.
modelBuilder.Entity<Profile>()
    .HasEnvelope(x => x.EmailEnvelope, purpose: "profile.email", tenant: x => x.TenantId);

services.AddKeyshiftEntityFrameworkCore();   // IEntityEncryptor, a singleton

// Write: one KMS call for up to 128 entities of one key, then an ordinary save.
db.AddRange(profiles);
await entityEncryptor.EncryptAsync(
    db, [.. profiles.Select(x => new EntityPlaintext<Profile>(x, GetEmail(x)))], x => x.EmailEnvelope, tenantId, ct);
await db.SaveChangesAsync(ct);

// Read: an ordinary query with a tenant filter, then one KMS call.
var page = await db.Profiles.AsNoTracking().Where(x => x.TenantId == tenantId).Take(100).ToListAsync(ct);
using var emails = await entityEncryptor.DecryptAsync(db, page, x => x.EmailEnvelope, tenantId, ct);
foreach (var item in emails)
{
    // item.Entity and one of: item.Plaintext, item.Error, or nothing if the column is NULL
}
```

`EncryptAsync` changes all entities or none and throws the first error. `DecryptAsync` reports an error per entity, as a batch of
the core does. The names may change in the implementation; the behavior is what is proposed.

### Answers to the difficulties

| Difficulty | Answer |
|---|---|
| Synchronous converters without other properties | Not used for encryption. A converter only checks locally that the value starts with the signature of Wire v1 |
| Many rows | One call per 128 rows with one key. With a key per tenant (`KeyTemplate`) a page of one tenant is still one call |
| Plaintext in the change tracker | It is never there. The tracker holds envelopes, both current and original values |
| Ids created by the database | The helper refuses a temporary or empty id before the KMS call. Use an id known before the save: a `Guid` created by EF Core, or HiLo. An identity column needs two saves, the first with an empty envelope |
| Synchronous `SaveChanges` | Works, because it does not call the KMS |
| Projections | A projection returns the envelope. Decrypt it with the core and your own context |
| Filters and sorting | Comparing with plaintext throws. Sorting by an envelope has no meaning. Search is a separate question, [#151](https://github.com/gardasar-code/levante-keyshift/issues/151) |
| `ExecuteUpdate` | Plaintext as a parameter throws. A value computed in the database is not checked, and neither is a changed tenant |
| Raw SQL | Bypasses the package. A `CHECK` constraint on the first four bytes stops plaintext there; the documentation and the sample show it for PostgreSQL |
| `dotnet ef` | All settings are in `OnModelCreating`, so the tool sees them. There are no options that exist only at startup |
| Retries of the execution strategy | A retry sends the same envelope, without a second KMS call. Encrypt before `CreateExecutionStrategy().ExecuteAsync`, not inside |
| Concurrency tokens | Work as usual, `xmin` was checked. The envelope is not bound to a revision, so after a conflict it can be saved again without the KMS |
| KMS inside a transaction | The helper throws if the context has an open transaction or there is a `TransactionScope`. It cannot see a transaction on another connection |
| Moving a row to another tenant | Saving a changed tenant property throws. It needs decryption, encryption and a new row, see [the context](../../operations/context.md#if-the-context-has-to-change) |

### Boundary of the first version

Included: `byte[]` properties of an ordinary entity, a tenant of type `Guid`, a single primary key of type `Guid`, `int`, `long`
or `string`. The object id is the key as `ToString("D")` for a `Guid` and invariant digits for a number. **This rule becomes part
of the stored data and can never change.** It gives the same context as the web sample, so such records can be read by the
package.

Not included: composite keys, owned and complex types, JSON columns, a context rule of one's own, migration between KMSs (the job
of the web sample stays), search, analyzers. `HasEnvelope` rejects an unsupported model when the model is built, not on the first
record.

## What the prototype showed

A throwaway prototype outside the repository, 27 December 2026, PostgreSQL 18.6 in a container: EF Core 10.0.16 with the Npgsql
provider 10.0.4 on .NET 10.0.16, and EF Core 11.0.1 with 11.0.0 on .NET 11.0.1. Both gave the same result. The KMS was the
in-memory provider of `Levante.Keyshift.Testing` with a call counter.

| Check | Explicit | Interceptors | Value converter |
|---|---|---|---|
| KMS calls to read 100 rows | **1** | 100 | 100 |
| KMS calls to write 100 rows | **1** | 100, one batch is possible | 100 |
| Reading 100 rows, KMS delay of 5 ms, at least 10 runs on each version | **7–16 ms** | 580–638 ms | Not measured |
| Plaintext in the tracker | No | In the tracked entity, not in its values | Current and original values, debug view |
| An envelope copied to another row | Not readable | Not readable | **All 100 rows readable** |

- 300 rows took 3 calls, and 5 values of 15 MiB also took 3: a list is split by both limits. The database had only envelopes, and
  the log of EF Core with `EnableSensitiveDataLogging` had no plaintext.
- After the owner of a row was changed in the database, the new owner could not read it. An envelope from another row failed
  alone, the other 98 rows of the page were read.
- With interceptors a page with one bad row failed as a whole. A change of only the plaintext property was not saved, and there
  was no error. A synchronous `SaveChanges` with only the asynchronous hook stored `NULL`. Inside a transaction of the application
  the KMS was called inside it too.
- After one transient failure `SaveChanges` made two attempts and no new KMS call.
- `dotnet ef migrations add` of both versions wrote the column name and length set next to `HasEnvelope` and the `CHECK`
  constraint. The purpose and the tenant are stored in the model snapshot as strings. **A changed purpose is not reported by
  `has-pending-model-changes`**, although old records become unreadable.
- `dotnet ef dbcontext optimize` kept the settings, and all checks also passed with the compiled model on EF Core 11.

## Alternatives

| Option | Why not |
|---|---|
| Interceptors for saving and materialization | Convenient code, but one blocking KMS call per row, and the losses listed above. A batch is impossible: the interceptor sees one entity at a time |
| Value converters | The same calls, plaintext in the tracker, and no tenant or id in the context. That breaks [ADR-008](adr-008-context-in-aad.md) |
| Only a sample, no package | The cheapest, and the fallback if this ADR is rejected. But every application then writes the checks again, and a missed one makes data unreadable |
| Transparent reading with cached keys | Needs keys in memory ([#153](https://github.com/gardasar-code/levante-keyshift/issues/153)) and a synchronous path in the core. Plaintext in the tracker stays |

## Impact

- **Threat model.** Nothing is weakened. S3 gets a second check: the tenant of the caller against the row. One new threat, the
  application stores plaintext in the envelope column: partial, because raw SQL is stopped only by the `CHECK` constraint. T5 (an
  old version of the record), a deleted envelope and I5 (an undisposed result) stay as they are.
- **Wire v1, AAD, `IKeyWrappingProvider` and accepted ADRs.** No change.
- **Public API.** Only in the new package: `HasEnvelope`, `IEntityEncryptor`, its item and result types, and the registration.
- **Dependencies.** The new package depends on `Levante.Keyshift` and `Microsoft.EntityFrameworkCore`, 10.0.x for `net10.0` and
  11.0.x for `net11.0`. It does not depend on a database provider. Existing packages get nothing.
- **Native AOT.** EF Core itself calls its support [highly experimental and not suited for
  production](https://learn.microsoft.com/ef/core/performance/nativeaot-and-precompiled-queries), and for the Npgsql provider it
  is [open work](https://github.com/npgsql/efcore.pg/issues/3257). A small application with the prototype on EF Core 11.0.1 was
  published with about a thousand warnings and then wrote and read 100 rows with one KMS call. This worked only when the check was
  made of lambdas: with a converter class of our own the query failed with an `InvalidCastException` in the generated code. On
  10.0.16 publishing by the documented steps stopped with an error. So the package does not declare AOT compatibility; the core
  and the adapter keep it.

## Acceptance of the implementation

Tests on PostgreSQL in both versions of EF Core: only envelopes in the database, 100 rows read with one KMS request, a changed
owner and a moved envelope are unreadable, no plaintext in the tracker and the log, every refusal of the table above, a retry, a
conflict. A test runs `dotnet ef migrations add` with settings that differ from the defaults and checks the migration, and another
one repeats the checks with a compiled model. One run goes through Vault and OpenBao. A sample shows the page, the job and the
`CHECK` constraint.

## Questions for the owner

On 27 December 2026 the owner accepted all recommendations below.

1. **Is the explicit variant enough for a package?** Recommended: yes, as a preview. If only transparent encryption is wanted, the
   answer is no-go.
2. **Refuse to work inside a transaction, or only document it?** Recommended: refuse, without a switch. An application that reads,
   decrypts and writes in one transaction has to use a concurrency token instead.
3. **Accept the rule for the object id?** Recommended: the primary key as described above. It cannot be changed later.
   Applications with another rule stay on the core.
4. **Release a package that does not promise Native AOT?** Recommended: yes, as with `StrictTls`, and say so in the documentation.

## Implementation

`Levante.Keyshift.EntityFrameworkCore`, [guide](../../operations/ef-core.md). What was settled on the way:

- All packages have one version, so "a preview" means the experimental mark `LKS9002`, as in `StrictTls`.
- The key has to be known before `HasEnvelope`. EF Core gives no way to check the finished model without a registration, so a key
  that is changed later is refused on the first call.
- Every envelope property of a model needs its own purpose. Otherwise the envelopes of two columns, or of two tables with equal ids,
  could be swapped unnoticed.
- `dotnet ef dbcontext optimize` runs in a test. Migrations are generated in a test by the same generator, but without the command: it
  writes a file into the sources.

## Consequences and revisit condition

The application still writes one line to encrypt and one to decrypt. This is deliberate: a KMS call and plaintext stay visible in
the code. A forgotten call to encrypt is not an error of the package: the envelope stays empty or old. Make the column `NOT NULL`
where a value is required.

One more package has to follow the versions of EF Core, with a container in its tests.

Not checked: other databases, entity inheritance, load, a real KMS under the prototype, demand from real users.

Revisit when EF Core gets asynchronous materialization, when #153 is decided, or when nobody has used the preview after two minor
releases: then leave the sample and drop the package.
