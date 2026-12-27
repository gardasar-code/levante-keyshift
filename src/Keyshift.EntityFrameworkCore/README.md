[Русский](https://github.com/gardasar-code/levante-keyshift/blob/main/src/Keyshift.EntityFrameworkCore/README.ru.md) | **English**

# Levante.Keyshift.EntityFrameworkCore

**Experimental:** the API can change in any version.

Encrypted properties in Entity Framework Core. The entity holds an envelope, not plaintext, so the package keeps the data out of
the change tracker, the log and the database. Raw SQL bypasses the model: add the constraint from the guide. A page of 100 rows is one KMS call. Every envelope is bound to its tenant and primary key.

```csharp
#pragma warning disable LKS9002 // The API is experimental.

// OnModelCreating
modelBuilder.Entity<Profile>().HasEnvelope(x => x.EmailEnvelope, purpose: "profile.email", tenant: x => x.TenantId);

// Registration, next to AddKeyshift
services.AddKeyshiftEntityFrameworkCore();

// Write
db.Add(profile);
await entityEncryptor.EncryptAsync<Profile>(db, [new(profile, data)], x => x.EmailEnvelope, tenantId, ct);
await db.SaveChangesAsync(ct);

// Read
var page = await db.Profiles.AsNoTracking().Where(x => x.TenantId == tenantId).OrderBy(x => x.Id).Take(100).ToListAsync(ct);
using var emails = await entityEncryptor.DecryptAsync(db, page, x => x.EmailEnvelope, tenantId, ct);
```

There is no transparent encryption: EF Core would call the KMS for every row. Needs EF Core 10 on .NET 10 or EF Core 11 on .NET 11,
tested with PostgreSQL. Native AOT is not supported.

Limits, errors and a sample: [Entity Framework Core](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/ef-core.md).

Licence: Apache-2.0.
