**Русский** | [English](README.md)

# Архитектурные решения

| ADR | Решение | Статус |
|---|---|---|
| [001](adr-001-application-envelope-encryption.ru.md) | Прикладное envelope encryption | Принято |
| [002](adr-002-minimal-provider-port.ru.md) | Минимальный порт провайдера | Принято, уточнено в ADR-011 |
| [003](adr-003-vault-transit-first.ru.md) | Первый адаптер — Vault Transit | Принято |
| [004](adr-004-versioned-protobuf.ru.md) | Версионированный Protobuf и независимый AAD | Принято, уточнено в ADR-012 |
| [005](adr-005-separate-rotation.ru.md) | Раздельная смена алгоритма, DEK и KEK | Принято |
| [006](adr-006-one-write-many-read.ru.md) | Один путь записи и несколько путей чтения | Принято, уточнено в ADR-009 |
| [007](adr-007-fail-closed.ru.md) | Отказ без результата | Принято |
| [008](adr-008-context-in-aad.ru.md) | Контекст связан с данными через AAD | Принято |
| [009](adr-009-policy-routing.ru.md) | Маршрутизация политик по purpose | Принято |
| [010](adr-010-exceptions-only.ru.md) | Единая модель ошибок на исключениях | Принято |
| [011](adr-011-buffers-and-key-ownership.ru.md) | Буферный API и владение DEK | Принято |
| [012](adr-012-wire-prefix-and-commitment.ru.md) | Префикс формата и key commitment | Принято |
| [013](adr-013-wrap-context-binding.ru.md) | Привязка обёртки к контексту | Принято |
| [014](adr-014-package-layout.ru.md) | Состав пакетов | Принято |
| [015](adr-015-token-in-memory.ru.md) | Токен Vault остаётся строкой | Принято |
| [016](adr-016-local-route-check.ru.md) | Локальная проверка маршрутов политики | Принято |
| [017](adr-017-strict-hybrid-tls.ru.md) | Обязательный гибридный TLS до KMS | Принято |
| [018](adr-018-batch-operations.ru.md) | Пакетные операции | Принято |
| [019](adr-019-second-data-cipher.ru.md) | Второй шифр данных | Принято |
| [020](adr-020-archive-for-recipient.ru.md) | Архивы для получателя без доступа к KMS | Принято, уточнено в ADR-022 |
| [021](adr-021-compatibility.ru.md) | Совместимость начиная с первой стабильной версии | Принято |
| [022](adr-022-data-for-outside-recipient.ru.md) | Данные для получателя вне KMS | Принято |
| [023](adr-023-key-version-in-record.ru.md) | Версия ключа в записи без обращения к KMS | Принято |
| [024](adr-024-kms-loss.ru.md) | Чтение данных при потере KMS | Предложено |
| [024](adr-024-kms-loss.ru.md) | Чтение данных при потере KMS | Принято |
| [025](adr-025-second-kms.ru.md) | Второй адаптер KMS: AWS KMS | Предложено |
| [025](adr-025-second-kms.ru.md) | Второй адаптер KMS: AWS KMS | Принято |
| [026](adr-026-ef-core.ru.md) | Свойства сущностей в EF Core | Предложено |
| [026](adr-026-ef-core.ru.md) | Свойства сущностей в EF Core | Принято |
| [027](adr-027-key-caching.ru.md) | Меньше вызовов KMS за счёт кеша ключей | Предложено |
| [027](adr-027-key-caching.ru.md) | Меньше вызовов KMS за счёт кеша ключей | Принято |
| [028](adr-028-large-objects.ru.md) | Объекты больше 16 MiB | Предложено |
| [028](adr-028-large-objects.ru.md) | Объекты больше 16 MiB | Принято |
| [029](adr-029-exact-match-search.ru.md) | Поиск по точному совпадению в зашифрованных полях | Предложено |
| [029](adr-029-exact-match-search.ru.md) | Поиск по точному совпадению в зашифрованных полях | Принято |

ADR 001–008 перенесены из [исходного комплекта](../../design/original/docs/adr.md) и приняты 22 декабря 2026 после сверки с кодом, 009–014 приняты при ревью архитектуры.
