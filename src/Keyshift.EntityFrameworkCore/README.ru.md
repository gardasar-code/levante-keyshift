**Русский** | [English](README.md)

# Levante.Keyshift.EntityFrameworkCore

**Экспериментальный пакет:** API может измениться в любой версии.

Зашифрованные свойства в Entity Framework Core. В сущности лежит контейнер, а не открытые данные, поэтому пакет не передаёт их в
change tracker, журнал и базу. SQL идёт мимо модели: добавьте ограничение из руководства. Страница из 100 строк — один вызов KMS. Каждый контейнер привязан к своему тенанту и первичному ключу.

```csharp
#pragma warning disable LKS9002 // API экспериментальный.

// OnModelCreating
modelBuilder.Entity<Profile>().HasEnvelope(x => x.EmailEnvelope, purpose: "profile.email", tenant: x => x.TenantId);

// Регистрация, рядом с AddKeyshift
services.AddKeyshiftEntityFrameworkCore();

// Запись
db.Add(profile);
await entityEncryptor.EncryptAsync<Profile>(db, [new(profile, data)], x => x.EmailEnvelope, tenantId, ct);
await db.SaveChangesAsync(ct);

// Чтение
var page = await db.Profiles.AsNoTracking().Where(x => x.TenantId == tenantId).OrderBy(x => x.Id).Take(100).ToListAsync(ct);
using var emails = await entityEncryptor.DecryptAsync(db, page, x => x.EmailEnvelope, tenantId, ct);
```

Прозрачного шифрования нет: EF Core вызывал бы KMS на каждую строку. Нужны EF Core 10 на .NET 10 или EF Core 11 на .NET 11,
проверено с PostgreSQL. Native AOT не поддерживается.

Ограничения, ошибки и пример: [Entity Framework Core](../../docs/operations/ef-core.ru.md).

Лицензия: Apache-2.0.
