**Русский** | [English](from-another-library.md)

# Переход с F23, Asherah или Vellum

Как перенести записи из другой библиотеки конвертного шифрования для .NET — F23.EnvelopeEncryption, GoDaddy Asherah или Vellum, — не
останавливая приложение. `IEnvelopeMigrator` здесь не поможет: он читает только записи Keyshift. Старая библиотека читает запись, Keyshift
шифрует её заново.

| Библиотека | Проверенная версия | Выпущена | Что сохранить до конца перехода |
|---|---|---|---|
| [F23.EnvelopeEncryption](#f23envelopeencryption) | 0.4.1 | 4 апреля 2024 | Все использованные версии ключа в Key Vault |
| [GoDaddy.Asherah.AppEncryption](#asherah) | 0.12.0 | 6 декабря 2026 | Metastore, ключ KMS, `productId`, `serviceId` и идентификаторы разделов |
| [Vellum.Core](#vellum) (`OkaySire/vellum`) | 0.4.2 | 28 сентября 2026 | Все поля конверта, таблицу ключей и ключ Transit |

Сведения о библиотеках проверены 27 декабря 2026 года. Другие версии могут вести себя иначе.

## Порядок

Шаги те же, что в [шифровании существующих данных](plaintext.ru.md), только вместо открытого текста — старая запись. Там есть SQL,
проверки и путь назад для каждого шага. Здесь — только отличия.

Пример — таблица `documents` с колонками `id`, `tenant_id`, `revision` и колонками старой библиотеки.

1. **[Добавьте колонку](plaintext.ru.md#1-добавьте-колонку)** `text_envelope bytea` для записи Keyshift. Старую колонку не используйте.
2. **[Пишите обе записи](plaintext.ru.md#2-пишите-в-обе-колонки).** Зашифруйте новое значение обеими библиотеками и сохраните обе записи
   одним `UPDATE`, который увеличивает `revision`. Чтение пока идёт из старой записи. Дождитесь остановки всех экземпляров прежней версии.
3. **[Перенесите старые записи](#фоновая-задача)** в фоне: прочитайте старой библиотекой, зашифруйте Keyshift, сохраните, если ревизия та
   же.
4. **[Сверьте](#сверка)** обе записи по всей таблице.
5. **[Читайте новую запись](plaintext.ru.md#5-читайте-из-конверта)**, но пишите по-прежнему обе. При ошибке не возвращайтесь к старой записи.
6. **[Удалите старые данные](#удаление-старых-данных).** После этого пути назад нет.

До начала:

- **Выберите [контекст](context.ru.md).** `TenantId` и `ResourceId` берутся из вашей таблицы, а не из старой записи.
- **Создайте для Keyshift новый ключ KMS,** даже если сам KMS остаётся прежним.
- **С шага 2 по шаг 5 для записи нужны оба KMS.** Если один из них не отвечает, запись должна завершиться ошибкой.

## Фоновая задача

От библиотеки зависит только `ReadOldAsync`, он описан ниже. `encryptor` — это `IEnvelopeEncryptor`, `store` выполняет SQL, а `Document` —
одна строка.

```csharp
static EncryptionContext CreateContext(Guid id, Guid tenantId) =>
    EncryptionContext.Create(tenantId, "document.text", id.ToString());

async Task<List<Guid>> MoveAsync(int batchSize, int maxSkipped, CancellationToken ct)
{
    var skipped = new List<Guid>();
    var last = Guid.Empty; // Не используется как идентификатор записи.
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

            // Если ревизия изменилась, ничего не пишется: приложение уже сохранило более новое значение.
            await store.TryMoveAsync(document.Id, document.Revision, envelope, ct);
        }

        last = batch[^1].Id;
    }

    return skipped;
}
```

```sql
-- ReadUnmovedAsync, добавьте в список колонки старой библиотеки
SELECT id, tenant_id, revision, text_envelope FROM documents
WHERE text_envelope IS NULL AND id > $1 ORDER BY id LIMIT $2;

-- TryMoveAsync
UPDATE documents SET text_envelope = $3, revision = revision + 1 WHERE id = $1 AND revision = $2;
```

- **Нечитаемая запись не переносится.** Задача вернёт её идентификатор и пойдёт дальше. Выясните причину по каждой: восстановите запись из
  резервной копии или решите с её владельцем, что она потеряна. До этого не удаляйте старые колонки.
- **Недоступный KMS выглядит так же, как повреждённая запись.** Поэтому задача останавливается, если не прочиталось больше `maxSkipped`
  записей. Начните с небольшого числа.
- **Ошибка Keyshift останавливает задачу.** Уже сохранённые записи остаются перенесёнными. Если `IsTransient` равен `true`, запустите её
  снова, иначе смотрите [ошибки](../reference/errors.ru.md).
- **Запускайте задачу, пока не останутся только пропущенные записи.** Запись, у которой ревизия сменилась во время переноса, могла
  остаться без конверта. Её возьмёт следующий запуск.

```sql
SELECT count(*) FROM documents WHERE text_envelope IS NULL;
```

## Сверка

Пройдите всю таблицу, как на [шаге 4](plaintext.ru.md#4-проверьте-покрытие), но сравнивайте с текстом из старой библиотеки:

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

Несовпавшую запись зашифруйте заново из старой, с тем же условием на ревизию. Совпадение доказывает, что перенос точен. Оно не
доказывает, что верна сама старая запись: смотрите [F23](#f23envelopeencryption) и [Vellum](#vellum).

## Удаление старых данных

Сначала перестаньте писать старую запись, затем удалите её колонки, как на [шаге 6](plaintext.ru.md#6-удалите-открытый-текст). Ключи —
в последнюю очередь:

- **Старые ключи нужны, пока вы можете восстановить резервную копию,** сделанную до удаления колонок. Без них старые записи в ней не
  прочитать.
- **Когда срок таких копий истёк,** удалите старые ключи, таблицы ключей и пакеты старой библиотеки. Если этими ключами пользуются другие
  приложения или таблицы, сначала перенесите их.
- До этого старые данные прочитает любой, у кого есть резервная копия и доступ к старому ключу.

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

- **Успешная расшифровка не доказывает, что запись цела.** Текст зашифрован AES-CBC без проверки подлинности. Изменённая запись может дать
  другой текст без ошибки, и Keyshift будет защищать его как верный. До переноса проверьте то, что можно проверить: формат значения,
  контрольную сумму или копию в другой системе.
- **Старый ключ нужен до последней записи и последней резервной копии.** В `KeyId` записана версия ключа в Key Vault, поэтому после ротации
  нужны и прежние версии.
- Код выше — для текста. Двоичные данные, записанные через `IContentEncryptionService`, читайте так: ключ расшифруйте через
  `IContentKeyEncryptionService`, а данные — через `DecryptContent`.

## Asherah

```csharp
async Task<byte[]> ReadOldAsync(Document document, CancellationToken ct)
{
    using var session = sessions.GetSessionBytes(document.Old.PartitionId);
    return await session.DecryptAsync(document.Old.Record);
}
```

- **Не меняйте и не удаляйте ничего, от чего зависят ключи:** metastore, ключ KMS, `productId`, `serviceId` и идентификатор раздела. Если
  одно из имён другое или в metastore нет ключа, чтение завершится ошибкой `MetadataMissingException`.
- **Раздел — это не `TenantId`.** Идентификатор раздела — любая строка, например пользователь или магазин. `TenantId` — постоянный `Guid`
  клиента. Как получить его из строки: [тенанты со строковыми идентификаторами](context.ru.md#тенанты-со-строковыми-идентификаторами).
- Если идентификатор раздела вычисляется, а не хранится, сохраните это правило в коде задачи.

## Vellum

```csharp
Task<byte[]> ReadOldAsync(Document document, CancellationToken ct)
{
    var old = document.Old;
    var record = new EncryptedPayload(
        old.Ciphertext, old.Nonce, new WrappedKey(old.WrappedDek, old.ProviderVersion), old.KeyId, old.FormatVersion);
    return vellum.DecryptAsync(record, $"tenant:{document.TenantId}", ct); // Тот scope, с которым запись создана.
}
```

- **Передавайте все поля, включая `KeyId` и `FormatVersion`.** Без `FormatVersion` конструктор берёт формат 1, и запись формата 2 не
  читается.
- **Записи формата 1 не привязаны к `scope`.** Они читаются и со `scope` другого тенанта, поэтому успешная расшифровка не доказывает, чья
  это запись. Владельца берите из своей базы. Если запись могла попасть в чужую строку, проверьте это до переноса: после него она
  принадлежит владельцу строки. Запись формата 2 с чужим `scope` не читается.
- **Сохраните таблицу ключей и ключ Transit до конца перехода.** С версии 0.4.0 ключ сначала ищется в таблице по `KeyId`, а копия из записи
  используется, только если это не удалось. Копия могла устареть.
- **Создайте для Keyshift отдельный ключ Transit,** даже в том же Vault. Тогда права и `min_decryption_version` двух ключей меняются
  независимо. Во время перехода не поднимайте `min_decryption_version` старого ключа. [Настройка ключа](vault.ru.md#ключ).

## Что проверено

С настоящими пакетами указанных версий на .NET 10 и .NET 11, `tests/Tests.OtherLibraries`:

- для каждой библиотеки: старые записи читаются, переносятся и читаются Keyshift; обновление во время переноса не теряется; устаревшая
  запись находится; задача останавливается, если нечитаемых записей слишком много;
- повреждённая запись Asherah и Vellum не переносится, остальные переносятся;
- изменённая запись F23 переносится с изменённым текстом, о чём сказано выше;
- что нужно каждой библиотеке для чтения: версия ключа у F23, имена и metastore у Asherah, `KeyId`, `FormatVersion` и `scope` у Vellum.

Таблица в этих тестах находится в памяти. Одновременные обновления в PostgreSQL проверены для задачи из
[шифрования существующих данных](plaintext.ru.md), условие на ревизию там то же.

**Не проверено:** SQL этой страницы в настоящей базе; Azure Key Vault, AWS KMS и Vault под старыми библиотеками и их таблицы ключей: в
тестах ключи в памяти. Не проверены также более новый пакет `GoDaddy.Asherah.Encryption`, двоичные данные и потоки F23 и перенос большой
таблицы.
