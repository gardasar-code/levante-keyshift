**Русский** | [English](overview.md)

# Устройство

```mermaid
flowchart TB
    app["Application"]
    subgraph core["Levante.Keyshift"]
        direction LR
        policies["Policies<br/>purpose → route"] ~~~ format["Format<br/>Wire v1"] ~~~ crypto["Crypto<br/>AES-256-GCM or ChaCha20-Poly1305"]
    end
    port(["IKeyWrappingProvider"])
    vault["Levante.Keyshift.Vault"]
    own["Your own adapter"]
    kms["Transit<br/>Vault / OpenBao"]
    app -->|"IEnvelopeEncryptor<br/>IEnvelopeMigrator"| core
    core --> port
    port --> vault
    port --> own
    vault --> kms
```

Ядро и адаптеры зависят только от `Levante.Keyshift.Abstractions` и друг о друге не знают.
Необязательный `Levante.Keyshift.Vault.StrictTls` заменяет TLS адаптера Transit и зависит от него ([ADR-017](decisions/adr-017-strict-hybrid-tls.ru.md)).
Необязательный `Levante.Keyshift.EntityFrameworkCore` стоит над ядром: строит контекст по модели EF Core и вызывает ядро пакетами
([ADR-026](decisions/adr-026-ef-core.ru.md)).

## Запись

1. Политика по `Purpose` проверяет арендатора и размер, затем даёт единственный маршрут записи.
2. Создаётся ключ данных. KMS возвращает его обёртку.
3. Данные шифруются алгоритмом маршрута, по умолчанию AES-256-GCM. AAD содержит версию, алгоритм и контекст.
4. Маршрут, обёртка, шифротекст и `key_commitment` записываются в контейнер.

## Чтение

1. Контейнер строго разбирается, маршрут сверяется с политикой. До этого момента сети нет.
2. KMS раскрывает ключ данных.
3. Проверяются `key_commitment` и тег. Только после этого данные получает вызывающий код.

Шифрование или чтение одной записи — это один вызов KMS, [пакету](#много-записей-сразу) нужно меньше. Каждая операция работает с одним снимком политики. Ключи данных не
кешируются.

## Много записей сразу

```csharp
using var batch = await encryptor.DecryptBatchAsync(
    [.. rows.Select(x => new EnvelopeBatchItem(x.Envelope, CreateContext(x)))], ct);
for (var i = 0; i < batch.Count; i++)
{
    var item = batch[i];
    if (item.IsSuccess)
    {
        Use(rows[i], item.Plaintext.Span);
    }
    else
    {
        logger.LogWarning("Record {Id} was not read: {Code}", rows[i].Id, item.Error.Code);
    }
}
```

- Записи с одним KMS и ключом идут в одном запросе. У каждой по-прежнему свой ключ данных и свой контекст.
- Одна повреждённая запись не скрывает остальные. **Проверяйте каждый результат:** из-за неудачной записи сам вызов не бросает
  исключение, даже если KMS недоступен.
- `EncryptBatchAsync` (с версии 0.2.0) так же пишет много записей: в каждом результате либо `Envelope`, либо `Error`. Повторяйте только неудачные.
- Пределы: 128 записей и 32 MiB в одном пакете — контейнеров, а при шифровании данных. Все расшифрованные данные остаются в памяти до освобождения пакета.
- Провайдер без поддержки пакетов получает вызовы по одному. Это работает, но выигрыша не даёт; не даёт его и пакет из одной
  записи. [Числа](../development/performance.ru.md#один-пакет-или-много-вызовов).
- Перенос записей в другой KMS устроен так же: [миграция](../operations/migration.ru.md#много-записей-одним-пакетом).

## Поиск по точному значению

`ISearchIndexer` (экспериментальный, с версии 0.2.0) вычисляет 32 байта, одинаковые у равных значений одного тенанта и назначения.
Приложение хранит их рядом с конвертом, а база ищет по ним и следит за уникальностью. Ядро хеширует значение вместе с контекстом, KMS
вычисляет HMAC этого хеша отдельным ключом. Ничего не кешируется, Wire v1 не меняется. Когда это применять и как заменить ключ:
[поиск по зашифрованному полю](../operations/search.ru.md).

## Смена политики

Изменение конфигурации собирает новый снимок целиком и подменяет ссылку. Если в нём есть ошибка, действует прежний
снимок, а в журнал и метрику `keyshift.policy.reloads` попадает отказ.

## Свой адаптер

Законченный пример с тестами и пошаговой инструкцией: [Samples.CustomAdapter](../../samples/Samples.CustomAdapter/README.ru.md).

Реализуйте `IKeyWrappingProvider`, зарегистрируйте его как singleton и запустите в тестах
`KeyWrappingProviderContract.VerifyAllAsync`. Ядро не доверяет адаптеру: проверяет размеры ответов и переводит
непредвиденные исключения в `KeyProviderException`.

Если адаптер объявляет `ProviderCapabilities.Rewrap`, вызовите и `VerifyRewrapAsync` с функцией, которая ротирует ключ в вашей KMS.
`VerifyAllAsync` сам ротировать ключ не может и не заметит адаптер, который теряет ключ данных при ротации или продолжает писать новые записи
прежней версией. Если шифрованию вашей KMS нужен новый nonce для каждой обёртки, вызовите `VerifyWrapIsRandomizedAsync`. Чтобы
вызывать адаптер напрямую в своих тестах, создавайте ключи данных через `TestSecretKey`. Проверка новых записей,
`VerifyWrapIsRandomizedAsync` и `TestSecretKey` есть с версии 0.2.0.

Если адаптер знает свои ключи без обращения к сети, реализуйте и `IKeyRouteValidator`: тогда политика с неизвестным ключом
будет отклонена до замены рабочей (ADR-016).

Если KMS принимает много ключей в одном запросе, реализуйте `IBatchKeyWrappingProvider` и объявите
`ProviderCapabilities.Batch` (ADR-018). Если KMS умеет вычислять HMAC, `IIndexKeyProvider` и `ProviderCapabilities.SearchIndex`
добавляют [поисковые индексы](../operations/search.ru.md#тесты) (ADR-029). Обёртка над другим провайдером должна передавать и эти
интерфейсы.
