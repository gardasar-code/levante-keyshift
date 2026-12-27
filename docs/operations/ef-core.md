[Русский](ef-core.ru.md) | **English**

# Entity Framework Core

The experimental package `Levante.Keyshift.EntityFrameworkCore` encrypts properties of entities in batches. The entity holds an
envelope, and a call of your code turns it into data. Available since 0.2.0. The reasons are in [ADR-026](../architecture/decisions/adr-026-ef-core.md).

## Setup

```bash
dotnet add package Levante.Keyshift.EntityFrameworkCore
```

The provider of your database must have the version of EF Core for your platform: on .NET 10 add
`dotnet add package Npgsql.EntityFrameworkCore.PostgreSQL --version "10.0.*"`.

1. Add a `byte[]?` property for the envelope and describe it in the model:

   ```csharp
   modelBuilder.Entity<Profile>(entity =>
   {
       entity.ToTable("profiles", x => x.HasCheckConstraint(
           "ck_profiles_email_envelope", "substring(email_envelope from 1 for 4) = '\\x4B530100'::bytea"));
       entity.HasEnvelope(x => x.EmailEnvelope, purpose: "profile.email", tenant: x => x.TenantId)
           .HasColumnName("email_envelope");
   });
   ```

   The constraint is for PostgreSQL. It stops plaintext in raw SQL, which bypasses the model.

2. Register the helper next to `AddKeyshift`. The policy for the purpose is set [as usual](../reference/configuration.md):

   ```csharp
   services.AddKeyshiftEntityFrameworkCore();
   ```

3. The package is experimental, and the build fails until you accept this in the project file:

   ```xml
   <NoWarn>$(NoWarn);LKS9002</NoWarn>
   ```

The examples below need `using Levante.Keyshift.EntityFrameworkCore;`. An application without tenants passes
[one constant value](context.md#without-tenants), but the entity still needs the property.

## Write and read

```csharp
// One KMS call for up to 128 entities. EF Core creates the Guid key in AddRange, so add the entities first.
db.AddRange(profiles);
await entityEncryptor.EncryptAsync(
    db, [.. profiles.Select(x => new EntityPlaintext<Profile>(x, GetEmail(x)))], x => x.EmailEnvelope, tenantId, ct);
await db.SaveChangesAsync(ct);

// One query and one KMS call.
var page = await db.Profiles.AsNoTracking().Where(x => x.TenantId == tenantId).OrderBy(x => x.Id).Take(100).ToListAsync(ct);
using var emails = await entityEncryptor.DecryptAsync(db, page, x => x.EmailEnvelope, tenantId, ct);
foreach (var item in emails)
{
    if (!item.IsSuccess)
    {
        logger.LogWarning("Profile {Id} was not read: {Code}", item.Entity.Id, item.Error.Code);
    }
    else if (item.Plaintext is not null)   // null: the column is NULL
    {
        Use(item.Entity, item.Plaintext.Span);
    }
}
```

- **Take the tenant from the authenticated user.** The helper compares it with every entity before the KMS call. If a query forgot
  the tenant filter, you get an error, not the data of others.
- `EncryptAsync` changes all entities or none. `DecryptAsync` reports an unreadable record in its `Error`, the others are read.
- `SaveChanges` never calls the KMS, so its synchronous version and the retries of the execution strategy work as usual.
- **Do not change the key or the tenant after encryption**, even before the first save: the envelope is bound to both.

## What is part of your data

The context consists of the tenant, the purpose and the primary key: a `Guid` as `ToString("D")`, a number in invariant digits,
a string as it is. **If any of them changes, the record cannot be read.** In particular:

- `dotnet ef` does not notice a changed `purpose`: there is no migration for it.
- A string key must come back from the database exactly as it was written. A column of a fixed length, `char(10)`, adds spaces.
  If the database ignores case, `ABC` finds the row `abc`, but an envelope written for `ABC` cannot be read as `abc`: read the row
  first and use its key.
- The [other rules for the context](context.md) apply too. Every envelope property of the model needs its own purpose, `HasEnvelope`
  checks this.

The core builds the same context with `EncryptionContext.Create(tenantId, "profile.email", id.ToString("D"))`. So records written
without the package can be read with it, and the other way round.

## Limits

| Case | What happens |
|---|---|
| The key is composite, missing, or not a `Guid`, `int`, `long` or `string` | An error when the model is built. If the key is changed after `HasEnvelope`, on the first call. Configure the key first |
| The database creates the key: an identity column or a default value | An error before the KMS call. Save the entity with an empty envelope, then encrypt and save again. Or use a `Guid` created by EF Core, or HiLo |
| The context has a transaction, or there is a `TransactionScope` | An error before the KMS call: a slow KMS would hold locks. To read, decrypt and write, use a concurrency token. A transaction on another connection is not noticed |
| Plaintext in the envelope property or in a query parameter | An error in `SaveChanges`, `ExecuteUpdate` or the query. A value computed in the database and raw SQL are stopped only by the constraint |
| The tenant of a saved entity is changed | An error in `SaveChanges`, but not in `ExecuteUpdate`. [How to move a record](context.md#if-the-context-has-to-change) |
| A detached entity with your tenant and the id of another tenant is saved with `Update` or `Remove` | `DbUpdateConcurrencyException`: `HasEnvelope` makes the tenant a concurrency token, and the row stays as it was. **On this error do not take the values from the database and repeat** if its tenant is another one: a repeated `Remove` would delete that row. `ExecuteUpdate`, `ExecuteDelete` and raw SQL need the tenant in their condition |
| The tenant and the envelope are in different tables: inheritance with a table per type, `SplitToTable` | **Not protected:** a detached entity with the id of another tenant can overwrite its envelope, and that record is lost. Keep both in one table, or read the row with the tenant filter before you change it |
| The key is `0`, or `Guid.Empty` | An error before the KMS call: EF Core takes this value for a key that is not set. Use the core for such a row |
| The KMS fails while a long list is read | The remaining parts get the same error without a call, so you wait for one timeout and not for each part |
| A projection, `Select(x => x.EmailEnvelope)` | Returns the envelope. Decrypt it with `IEnvelopeEncryptor` |
| Filtering or sorting by the data | Impossible: equal values have different envelopes. For an exact value there is a separate [search index](search.md) |
| Owned and complex types, JSON columns, a context rule of your own | Not supported. Use the core |

The error codes are in the [reference](../reference/errors.md#usage-and-configuration-errors).

## Moving to another KMS

The package does not replace the [migration job](migration.md#background-job). The job works with envelopes and uses
`IEnvelopeMigrator`. With EF Core it reads a projection and saves with `ExecuteUpdate`, which compares the version in the same statement:

```csharp
await db.Profiles
    .Where(x => x.Id == record.Id && x.Version == record.Version)
    .ExecuteUpdateAsync(x => x.SetProperty(y => y.EmailEnvelope, envelope), ct);   // 0 rows: a newer value, do not overwrite
```

## Sample

[`samples/Samples.EntityFrameworkCore`](../../samples/Samples.EntityFrameworkCore/Program.cs) writes 200 profiles, reads them page by
page, and moves them from Vault to OpenBao. It runs as `entity-demo` in the stand, Docker is needed:

```bash
dotnet run --project samples/Samples.AppHost
```

## What was checked

EF Core 10 on .NET 10 and EF Core 11 on .NET 11 with PostgreSQL 18, also with a model compiled by `dotnet ef dbcontext optimize`; the
sample with Vault and OpenBao. **Not checked:** other databases, load. Entity inheritance and SQLite were tried only once, outside the test suite. Native AOT is not supported.
