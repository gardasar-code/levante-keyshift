**Русский** | [English](ef-core.md)

# Entity Framework Core

Экспериментальный пакет `Levante.Keyshift.EntityFrameworkCore` шифрует свойства сущностей пакетами. В сущности лежит контейнер, а в
данные его превращает вызов из вашего кода. Почему так, объясняет [ADR-026](../architecture/decisions/adr-026-ef-core.ru.md).

## Настройка

1. Добавьте свойство `byte[]?` для контейнера и опишите его в модели:

   ```csharp
   modelBuilder.Entity<Profile>(entity =>
   {
       entity.ToTable("profiles", x => x.HasCheckConstraint(
           "ck_profiles_email_envelope", "substring(email_envelope from 1 for 4) = '\\x4B530100'::bytea"));
       entity.HasEnvelope(x => x.EmailEnvelope, purpose: "profile.email", tenant: x => x.TenantId)
           .HasColumnName("email_envelope");
   });
   ```

   Ограничение написано для PostgreSQL. Оно не пускает открытые данные через SQL, который идёт мимо модели.

2. Зарегистрируйте помощник рядом с `AddKeyshift`. Политика для назначения задаётся [как обычно](../reference/configuration.ru.md):

   ```csharp
   services.AddKeyshiftEntityFrameworkCore();
   ```

3. Подавите `LKS9002` в проекте: пакет экспериментальный.

## Запись и чтение

```csharp
// Один вызов KMS на 128 сущностей. Ключ Guid EF Core создаёт в AddRange, поэтому сначала добавьте сущности.
db.AddRange(profiles);
await entityEncryptor.EncryptAsync(
    db, [.. profiles.Select(x => new EntityPlaintext<Profile>(x, GetEmail(x)))], x => x.EmailEnvelope, tenantId, ct);
await db.SaveChangesAsync(ct);

// Один запрос к базе и один вызов KMS.
var page = await db.Profiles.AsNoTracking().Where(x => x.TenantId == tenantId).Take(100).ToListAsync(ct);
using var emails = await entityEncryptor.DecryptAsync(db, page, x => x.EmailEnvelope, tenantId, ct);
foreach (var item in emails)
{
    if (!item.IsSuccess)
    {
        logger.LogWarning("Profile {Id} was not read: {Code}", item.Entity.Id, item.Error.Code);
    }
    else if (item.Plaintext is not null)   // null: в колонке NULL
    {
        Use(item.Entity, item.Plaintext.Span);
    }
}
```

- **Берите тенанта у проверенного пользователя.** Помощник сравнивает его с каждой сущностью до вызова KMS. Если в запросе забыли
  фильтр по тенанту, вы получите ошибку, а не чужие данные.
- `EncryptAsync` меняет все сущности или ни одной. `DecryptAsync` сообщает о нечитаемой записи в её `Error`, остальные читаются.
- `SaveChanges` не вызывает KMS, поэтому его синхронная версия и повторы execution strategy работают как обычно.
- **Не меняйте ключ и тенанта после шифрования**, даже до первого сохранения: контейнер привязан к обоим.

## Что становится частью ваших данных

Контекст состоит из тенанта, назначения и первичного ключа: `Guid` как `ToString("D")`, число цифрами без учёта культуры, строка
как есть. **Если изменить что-либо из этого, запись не прочитать.** В частности:

- `dotnet ef` не замечает изменения `purpose`: миграции для него не будет.
- Строковый ключ должен возвращаться из базы точно таким, каким был записан. Колонка постоянной длины, `char(10)`, добавляет пробелы.
- Действуют и [остальные правила контекста](context.ru.md). Каждому свойству-контейнеру модели нужно своё назначение, `HasEnvelope` это
  проверяет.

Ядро строит тот же контекст вызовом `EncryptionContext.Create(tenantId, "profile.email", id.ToString("D"))`. Поэтому записи, сделанные
без пакета, читаются через него, и наоборот.

## Ограничения

| Случай | Что произойдёт |
|---|---|
| Ключ составной, отсутствует или не `Guid`, `int`, `long` или `string` | Ошибка при построении модели. Если ключ изменён после `HasEnvelope` — при первом вызове. Настраивайте ключ раньше |
| Ключ создаёт база: колонка identity или значение по умолчанию | Ошибка до вызова KMS. Сохраните сущность с пустым контейнером, затем зашифруйте и сохраните ещё раз. Либо берите `Guid`, который создаёт EF Core, или HiLo |
| У контекста есть транзакция или открыт `TransactionScope` | Ошибка до вызова KMS: медленный KMS держал бы блокировки. Чтобы прочитать, расшифровать и записать, используйте concurrency token. Транзакция на другом соединении не видна |
| Открытые данные в свойстве-контейнере или в параметре запроса | Ошибка в `SaveChanges`, `ExecuteUpdate` или запросе. Значение, вычисленное в базе, и SQL в обход модели остановит только ограничение |
| У сохранённой сущности изменён тенант | Ошибка в `SaveChanges`, но не в `ExecuteUpdate`. [Как перенести запись](context.ru.md#если-контекст-нужно-сменить) |
| Отсоединённую сущность с вашим тенантом и id чужой записи сохраняют через `Update` или `Remove` | `DbUpdateConcurrencyException`: `HasEnvelope` делает тенанта concurrency token, строка не меняется. В `ExecuteUpdate`, `ExecuteDelete` и SQL условие на тенанта добавляйте сами |
| Ключ равен `0` или `Guid.Empty` | Ошибка до вызова KMS: EF Core считает такой ключ незаданным. Для такой строки используйте ядро |
| KMS отказал при чтении длинного списка | Остальные части получат ту же ошибку без вызова, поэтому ждать придётся один таймаут, а не по одному на часть |
| Проекция, `Select(x => x.EmailEnvelope)` | Вернёт контейнер. Расшифруйте его через `IEnvelopeEncryptor` |
| Фильтр или сортировка по данным | Невозможны: у одинаковых значений разные контейнеры |
| Owned и complex types, колонки JSON, своё правило контекста | Не поддерживаются. Используйте ядро |

Коды ошибок — в [справочнике](../reference/errors.ru.md#ошибки-использования-и-настройки).

## Переход на другой KMS

Пакет не заменяет [задачу миграции](migration.ru.md#фоновая-задача). Она работает с контейнерами и использует `IEnvelopeMigrator`. С
EF Core задача читает проекцию и сохраняет через `ExecuteUpdate`, который сравнивает версию в той же команде:

```csharp
await db.Profiles
    .Where(x => x.Id == record.Id && x.Version == record.Version)
    .ExecuteUpdateAsync(x => x.SetProperty(y => y.EmailEnvelope, envelope), ct);   // 0 строк: есть новое значение, не затирайте его
```

## Пример

[`samples/Samples.EntityFrameworkCore`](../../samples/Samples.EntityFrameworkCore/Program.cs) записывает 200 профилей, читает их
постранично и переносит из Vault в OpenBao. В стенде он запускается как `entity-demo`, нужен Docker:

```bash
dotnet run --project samples/Samples.AppHost
```

## Что проверено

EF Core 10 на .NET 10 и EF Core 11 на .NET 11 с PostgreSQL 18, в том числе с моделью, скомпилированной `dotnet ef dbcontext optimize`;
пример — с Vault и OpenBao. **Не проверено:** другие базы, наследование сущностей, нагрузка. Native AOT не поддерживается.
