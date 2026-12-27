**Русский** | [English](errors.md)

# Ошибки

Сообщение начинается с кода `LKS####`. Значений контекста, имён ключей, токенов и ответов KMS в нём нет.

## Отказы операций: `KeyshiftException.Code`

| Код | Значение | Повторять | Что проверить |
|---|---|---|---|
| 1001 | `InvalidEnvelope` | Нет | Байты записи повреждены или это не контейнер |
| 1002 | `UnsupportedFormat` | Нет | Запись создана более новой версией SDK |
| 1003 | `AuthenticationFailed` | Нет | Данные изменены или передан другой контекст |
| 2001 | `PolicyViolation` | Нет | Политика, арендатор, размер, список `Read` |
| 3001 | `KeyUnavailable` | Нет | Права токена, имя ключа, список `Keys` |
| 3002 | `ProviderUnavailable` | Да | KMS, сеть, TLS, файл токена |
| 3003 | `ProviderTimeout` | Да | Нагрузка KMS, `OperationTimeout` |
| 3004 | `ProviderRejected` | Нет | Отозванная версия ключа, удалённый ключ, чужая обёртка, `ContextBinding` |
| 4001 | `Overloaded` | Да | `MaxConcurrency`, `MaxQueueLength`, нагрузка |

Решайте о повторе по `IsTransient`: адаптер уже повторил запрос сам, поэтому добавляйте только редкие повторы на уровне
задачи. Отмена вызывающим кодом приходит как `OperationCanceledException`.

Пакетные операции сообщают о тех же ошибках, но в `Error` каждой записи, а не исключением. Если неудачен весь запрос к KMS, у всех
его записей одна и та же ошибка. Исключением приходят только отмена и ошибки использования.

Transit отвечает `400` и на подмену, и на чужой контекст, и на отозванную версию ключа. SDK эти случаи не различает.

## Ошибки использования и настройки

| Коды | Тип | Где |
|---|---|---|
| 5001–5004 | `ArgumentException` | Контекст |
| 5005–5006 | `ArgumentException` | Пределы пакета: 128 записей, 32 MiB |
| 5007–5008 | `ArgumentException` | Начиная с 0.2.0. Контекст [поискового индекса](../operations/search.ru.md) |
| 5101–5105 | `ArgumentException`, `InvalidOperationException`, `NotSupportedException` | Ключ данных, возможности провайдера |
| 5106 | `ArgumentException` | Начиная с 0.2.0. `EncryptStringAsync` и `ComputeStringAsync`: одиночный суррогат. `DecryptStringAsync`: данные не в UTF-8, читайте их через `DecryptAsync`. `catch (KeyshiftException)` её не ловит |
| 5200–5217, 5219–5224 | `OptionsValidationException`, `PlatformNotSupportedException` | Политики |
| 5218 | `InvalidOperationException` | Повторный вызов `AddKeyshift` |
| 5301–5303 | `ArgumentException`, `KeyNotFoundException` | Тестовые KMS |
| 5401–5413 | `OptionsValidationException` | Адаптер Transit |
| 5414–5415 | `NotSupportedException`, `ArgumentException` | Вызов адаптера Transit |
| 5416 | `OptionsValidationException` | Адаптер Transit, `CertificateRevocationMode` |
| 5417–5419 | `OptionsValidationException` | Адаптер Transit, клиентский сертификат |
| 5420 | `OptionsValidationException` | Адаптер Transit, пересекающиеся шаблоны в `Keys` |
| 5421 | `OptionsValidationException` | Адаптер Transit, строгий TLS вместе с `AllowInsecureHttp` |
| 5422 | `OptionsValidationException` | Адаптер Transit, настройка с неизвестным именем или неверным значением |
| 5501 | `ArgumentException` | EF Core: свойство не описано через `HasEnvelope` |
| 5502 | `InvalidOperationException` | EF Core: неподдерживаемый первичный ключ |
| 5503 | `ArgumentException` | EF Core: назначение в `HasEnvelope` неверное или уже занято |
| 5504 | `InvalidOperationException` | EF Core: вызов внутри транзакции |
| 5505 | `InvalidOperationException` | EF Core: ключ сущности ещё не известен |
| 5506 | `InvalidOperationException` | EF Core: сущность принадлежит другому тенанту |
| 5507 | `InvalidOperationException` | EF Core: открытые данные вместо контейнера |
