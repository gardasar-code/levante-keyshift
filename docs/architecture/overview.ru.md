**Русский** | [English](overview.md)

# Устройство

```mermaid
flowchart TB
    app["Application"]
    subgraph core["Levante.Keyshift"]
        direction LR
        policies["Policies<br/>purpose → route"] ~~~ format["Format<br/>Wire v1"] ~~~ crypto["Crypto<br/>AES-256-GCM"]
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

## Запись

1. Политика по `Purpose` проверяет арендатора и размер, затем даёт единственный маршрут записи.
2. Создаётся ключ данных. KMS возвращает его обёртку.
3. Данные шифруются AES-256-GCM. AAD содержит версию, алгоритм и контекст.
4. Маршрут, обёртка, шифротекст и `key_commitment` записываются в контейнер.

## Чтение

1. Контейнер строго разбирается, маршрут сверяется с политикой. До этого момента сети нет.
2. KMS раскрывает ключ данных.
3. Проверяются `key_commitment` и тег. Только после этого данные получает вызывающий код.

Каждая операция делает один вызов KMS и работает с одним снимком политики. Ключи данных не кешируются.

## Смена политики

Изменение конфигурации собирает новый снимок целиком и подменяет ссылку. Если в нём есть ошибка, действует прежний
снимок, а в журнал и метрику `keyshift.policy.reloads` попадает отказ.

## Свой адаптер

Реализуйте `IKeyWrappingProvider`, зарегистрируйте его как singleton и запустите в тестах
`KeyWrappingProviderContract.VerifyAllAsync`. Ядро не доверяет адаптеру: проверяет размеры ответов и переводит
непредвиденные исключения в `KeyProviderException`.

Если адаптер знает свои ключи без обращения к сети, реализуйте и `IKeyRouteValidator`: тогда политика с неизвестным ключом
будет отклонена до замены рабочей (ADR-016).
