**Русский** | [English](plaintext.md)

# Шифрование существующих данных

Как начать использовать SDK, если в хранилище уже лежит открытый текст. У каждого шага, кроме последнего, есть проверка и
путь назад. Приложение всё это время работает.

Пример — таблица PostgreSQL `profiles` с колонками `id`, `tenant_id`, `email` и `revision`. Если колонки `revision` нет, сначала
добавьте её: `bigint NOT NULL DEFAULT 1`. Если `email` может быть `NULL`, храните `NULL` в обеих колонках и добавьте
`email IS NOT NULL` в индекс и во все условия с `email_envelope IS NULL`.

В коде ниже `encryptor` — это `IEnvelopeEncryptor`, `store` выполняет SQL, показанный рядом, а `Profile` — одна строка результата.

## До начала

- **Поиск перестанет работать.** Каждое шифрование даёт другой результат, поэтому поиск, сортировка, соединения и уникальные
  индексы по зашифрованной колонке бесполезны. Найдите такие запросы заранее. Для поиска по точному значению и уникальности есть
  экспериментальный [поисковый индекс](search.ru.md) (начиная с 0.2.0), но он подходит не каждому полю. Обычный хеш почты или телефона легко подобрать.
- **Контекст должен быть известен до записи.** В него входит идентификатор записи, поэтому его создаёт приложение, а не база.
  Контекст должен быть одинаковым при записи, заполнении и чтении:

```csharp
static EncryptionContext CreateContext(Guid id, Guid tenantId) =>
    EncryptionContext.Create(tenantId, "profile.email", id.ToString());
```

- **Начиная с шага 2 для записи нужен KMS.** Если KMS не отвечает, запись должна завершиться ошибкой. Не сохраняйте один
  открытый текст: прежний конверт перестанет ему соответствовать.
- **Найдите всех, кто пишет в колонку:** другие сервисы, скрипты, ручные правки. Каждый из них должен писать обе колонки или
  перестать писать.

## 1. Добавьте колонку

```sql
ALTER TABLE profiles ADD COLUMN email_envelope bytea;
```

**Проверка:** текущая версия приложения работает как раньше. Она не должна зависеть от набора колонок, например через
`SELECT *`.

`ALTER TABLE` здесь и на шаге 6 требует короткой исключительной блокировки. Задайте `lock_timeout`, чтобы ожидание долгой
транзакции не остановило все остальные запросы.

**Путь назад:** удалите новую колонку.

## 2. Пишите в обе колонки

Сначала зашифруйте, потом открывайте транзакцию: не держите её открытой во время вызова KMS.

```csharp
var envelope = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(id, tenantId), ct);
await store.UpdateAsync(id, email, envelope, ct);
```

```sql
INSERT INTO profiles (id, tenant_id, email, email_envelope, revision) VALUES ($1, $2, $3, $4, 1);
UPDATE profiles SET email = $2, email_envelope = $3, revision = revision + 1 WHERE id = $1;
```

Обе колонки меняются одной командой, поэтому всегда соответствуют друг другу. Каждая запись увеличивает `revision`, в том числе
при изменении других колонок. Если новое значение зависит от старого, добавьте `AND revision = $4` с прочитанной ревизией и
повторяйте при конфликте.

Чтение пока идёт из открытого текста.

> **Не начинайте шаг 3, пока не остановлены все экземпляры прежней версии.** Такой экземпляр меняет только открытый текст
> и может не увеличить ревизию. Тогда в конверте остаётся старое значение, и по ревизии этого не видно.

Во время выката обе версии работают вместе, поэтому часть конвертов уже могла устареть. Пока их никто не читает, это
безвредно, а шаг 4 их найдёт и исправит.

**Проверка:** процессов прежней версии не осталось, у новых и изменённых записей есть конверт.

**Путь назад:** верните прежнюю версию. С этого момента конверты устаревают, поэтому потом начните снова с этого шага и не
пропускайте шаг 4.

## 3. Заполните старые записи

Индекс ускоряет поиск оставшихся записей. Создавайте его вне транзакции:

```sql
CREATE INDEX CONCURRENTLY profiles_unfilled ON profiles (id) WHERE email_envelope IS NULL;
```

Задача. `EncryptBatchAsync` есть с версии 0.2.0, в 0.1.x вызывайте `EncryptAsync` для каждой записи:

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

- **Параллельное изменение не теряется.** База сравнивает ревизию в момент записи. Одна обновлённая строка означает успех,
  ноль — приложение успело раньше. Если конверта у записи всё ещё нет, задача возьмёт её снова. На уровнях `REPEATABLE READ` и
  `SERIALIZABLE` конфликт приходит ошибкой `40001`: перечитайте запись.
- **Задачу можно остановить в любой момент.** Прогресс хранится в самих данных: следующий запуск берёт только записи без
  конверта. Две задачи сразу безопасны, но тратят лишние вызовы KMS.
- **Один запрос к KMS на каждый ключ в пакете.** `batchSize` не больше 128, а тексты пакета вместе не больше 32 MiB. Запросы с
  разными ключами идут по очереди. Если у каждого арендатора свой ключ, читайте записи по одному арендатору: при 128 арендаторах
  в пакете будет 128 запросов подряд. [Числа](../development/performance.ru.md#один-пакет-или-много-вызовов).
- **Ошибка останавливает задачу.** Записи того же пакета до неудачной сохранены. Если `IsTransient` равно `true`, запустите её снова, иначе сначала устраните причину, см.
  [ошибки](../reference/errors.ru.md).

**Проверка:** запрос возвращает ноль.

```sql
SELECT count(*) FROM profiles WHERE email_envelope IS NULL;
```

**Путь назад:** остановите задачу. Уже записанные конверты не мешают.

## 4. Проверьте покрытие

Того, что записей без конверта нет, недостаточно: конверт может быть устаревшим. Пройдите **всю** таблицу, расшифруйте
каждый конверт и сравните с открытым текстом:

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

Открытый текст и конверт читаются одним запросом, поэтому изменение во время проверки не выглядит как расхождение. Запись с
расхождением шифруется заново из открытого текста с тем же условием на ревизию.

**Проверка:** `CheckAsync` возвращает ноль, и запрос из шага 3 возвращает ноль. Если расхождения нашлись, повторите проверку. Если
они появляются снова, кто-то всё ещё пишет только открытый текст: найдите его, прежде чем идти дальше. `AuthenticationFailed`
означает, что запись изменили или её контекст отличается от того, с которым её писали.

Не пишите сравниваемые значения в журнал. Для решения достаточно числа расхождений.

**Путь назад:** не нужен, чтение всё ещё идёт из открытого текста. Индекс больше не нужен:

```sql
DROP INDEX CONCURRENTLY profiles_unfilled;
```

## 5. Читайте из конверта

```sql
SELECT email_envelope FROM profiles WHERE id = $1;
```

Выпустите версию, которая читает только конверт и по-прежнему пишет в обе колонки. Не возвращайтесь к открытому тексту при
ошибке расшифровки: это скроет ошибку до шага 6.

**Проверка:** у `keyshift.operation.duration{operation="decrypt"}` нет `outcome`, кроме `success`, и приложение проработало достаточно долго, чтобы
выполнились и редкие операции, например месячные отчёты. Затем ещё раз выполните шаг 4.

**Путь назад:** верните версию из шага 2. Она читает открытый текст, а он актуален, потому что пишутся обе колонки. Не
возвращайтесь к более старой версии: конверты начнут устаревать.

## 6. Удалите открытый текст

> **После этого шага пути назад нет.** До него убедитесь, что у KMS есть [резервная копия](kms-backup.ru.md) и её восстановление проверено.
> Без ключа данные потеряны.

Сначала разрешите базе записи без открытого текста:

```sql
ALTER TABLE profiles ALTER COLUMN email DROP NOT NULL;
```

Выпустите версию, которая вообще не упоминает колонку `email`:

```sql
INSERT INTO profiles (id, tenant_id, email_envelope, revision) VALUES ($1, $2, $3, 1);
UPDATE profiles SET email_envelope = $2, revision = revision + 1 WHERE id = $1;
```

С первой её записи открытый текст неактуален, и читать его больше нельзя. Вернуться к версии из шага 5 можно, пока колонка
не удалена.

Когда экземпляров версии из шага 5 не осталось, удалите колонку:

```sql
ALTER TABLE profiles DROP COLUMN email;
```

**Проверка:** приложение читает и пишет без ошибок, колонки больше нет.

## Что остаётся после удаления

Удаление колонки не стирает открытый текст отовсюду. Он остаётся:

- **в самой таблице:** PostgreSQL только скрывает колонку, байты лежат, пока строка не перезаписана. `VACUUM FULL`
  перезаписывает таблицу, но полностью её блокирует;
- **в свободных страницах и блоках диска,** которые ещё не перезаписаны;
- **в WAL, репликах и резервных копиях:** пока у них не истечёт срок или их не удалят;
- **в журналах,** если база или приложение писали параметры запросов, и **в выгрузках и копиях** таблицы в других системах.

Решите, сколько живут старые копии и кто может их читать. Пока они существуют, данные в них шифрованием не защищены.

## Нагрузка на KMS

Заполнение стоит одного запроса к KMS на пакет, если у всех его записей один ключ: около 8000 запросов на миллион записей пакетами по
128. Каждый проход проверки стоит одного вызова на запись, запись с расхождением — ещё одного. Миллион записей при 500 вызовах в
секунду — это около 33 минут на каждую проверку.

`MaxConcurrency` ограничивает одновременные вызовы одного провайдера в одном процессе. Задача внутри приложения делит этот
предел с запросами пользователей, поэтому держите `MaxDegreeOfParallelism` проверки заметно ниже него. У отдельного процесса свой предел, а
KMS получает сумму обоих. Следите за задержкой KMS и `LKS4001` и снижайте параллельность, если они растут.
