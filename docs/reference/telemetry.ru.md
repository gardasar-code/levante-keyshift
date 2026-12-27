**Русский** | [English](telemetry.md)

# Телеметрия

```csharp
builder.Services.AddOpenTelemetry()
    .WithMetrics(x => x.AddMeter(KeyshiftDiagnostics.MeterName, VaultTransitDiagnostics.MeterName))
    .WithTracing(x => x.AddSource(KeyshiftDiagnostics.ActivitySourceName));
```

SDK использует `System.Diagnostics` и от OpenTelemetry не зависит.

| Метрика | Тип | Атрибуты |
|---|---|---|
| `keyshift.operation.duration` | Гистограмма, с | `operation`, `outcome`, `provider.id`, `route` |
| `keyshift.batch.records` | Счётчик | `operation`, `outcome`, `provider.id`, `route` |
| `keyshift.migrations` | Счётчик | `action`: `unchanged`, `rewrapped`, `reencrypted` |
| `keyshift.policy.reloads` | Счётчик | `outcome`: `applied`, `rejected` |
| `keyshift.vault.request.duration` | Гистограмма, с | `provider.id`, `operation`, `status` |
| `keyshift.vault.retries` | Счётчик | `provider.id`, `operation`, `reason`: `backoff`, `token_refresh` |
| `keyshift.vault.overloads` | Счётчик | `provider.id` |
| `keyshift.vault.reloads` | Счётчик | `provider.id`, `kind`: `client_certificate`, `token`; `outcome`: `applied`, `failed` |
| `keyshift.vault.tls.info` | Gauge, всегда 1 | `provider.id`, `tls.mode`: `system_default`, `require_x25519mlkem768`, `none`; `tls.group` |

`route` равен `write`, если запись уже на текущем маршруте, и `read`, если ещё нет. Число
измерений с `operation="decrypt"` и `route="read"` показывает, сколько чтений остаётся на старом KMS. Записи, которые никто
не читает, в нём не видны, поэтому для [завершения миграции](../operations/migration.ru.md#закончена-ли-миграция) его
недостаточно.

Пакет — это одно измерение `keyshift.operation.duration` с `operation`, равным `encrypt_batch`, `decrypt_batch` или
`migrate_batch`, без провайдера и маршрута: их может быть несколько. Если хотя бы одна запись неудачна, `outcome` равен `failed_records`. Результат и
маршрут каждой записи — в `keyshift.batch.records`, поэтому с пакетами смотрите обе метрики: например, чтения, которые остаются на
старом KMS, считает и `keyshift.batch.records{operation="decrypt_batch", route="read"}`. В `keyshift.vault.request.duration` пакет —
один запрос, и `status="400"` там может означать, что неудачна только часть элементов.

[Поисковый индекс](../operations/search.ru.md) измеряется с `operation`, равным `index` или `index_batch`, и без `route`: маршрутов
чтения и записи у него нет. В метриках адаптера Vault его запросы называются `hmac`.

`status` — код HTTP этой попытки, а если ответа не было — `connection_error`, `timeout` (истёк срок операции) или `canceled`
(отменил вызывающий код).

`keyshift.vault.retries` считает повторные запросы. `backoff` — повтор после временного сбоя, их число ограничивает
`MaxRetries`. `token_refresh` — один повтор после 403, если в файле уже новый токен; `MaxRetries` его не ограничивает.

`keyshift.vault.tls.info` показывает запрошенный режим TLS каждого провайдера и группу обмена ключами его последнего соединения.
`tls.group` равен `unknown` до первого соединения, а с `system_default` — всегда: .NET группу не показывает. `none` — провайдер
с адресом `http`.

`keyshift.vault.reloads` считает перезагрузки файлов клиентского сертификата и токена. `failed` — файлов нет, они испорчены
или не подходят друг другу, и работает прежний сертификат или токен. Первая загрузка и файлы без изменений не считаются.
Файлы проверяются только во время операций, не чаще раза в `TokenRefreshInterval`; токен читается ещё и после 403. Пока
проблема остаётся, каждая проверка добавляет ещё один `failed`.

Операция создаёт спан `keyshift.{operation}` с теми же атрибутами. Арендатор, назначение, объект и имена ключей в телеметрию
не попадают. HTTP-спаны адаптера отключены намеренно: в адресе запроса есть имя ключа.

## Ноль или нет данных

Метрика появляется в системе мониторинга только после первого измерения с такими атрибутами. Поэтому, пока никто не читал со старого
маршрута, `route="read"` не равен нулю, а отсутствует. Запрос по нему ничего не вернёт — точно так же, как если приложение
остановлено или его метрики не доходят.

Этот запрос для Prometheus различает такие случаи. Вместо `7d` подставьте период, за который ваши данные обычно читают:

```promql
(
  (sum(increase(keyshift_operation_duration_seconds_count{operation="decrypt",route="read"}[7d])) or vector(0))
  +
  (sum(
    last_over_time(keyshift_operation_duration_seconds_count{operation="decrypt",route="read"}[7d])
    unless keyshift_operation_duration_seconds_count{operation="decrypt",route="read"} offset 7d
  ) or vector(0))
)
and on()
(sum(increase(keyshift_operation_duration_seconds_count{operation="decrypt",outcome="success"}[7d])) > 0)
```

| Результат | Что значит |
|---|---|
| Больше нуля | Чтения со старого маршрута были. Число приблизительное: смотрите только на то, ноль ли это |
| `0` | Данные читали, но не со старого маршрута |
| Пусто | Успешных чтений не было или нет данных. О старом маршруте это ничего не говорит |

Второе слагаемое нужно потому, что `increase` не видит первое чтение нового экземпляра: его ряд сразу начинается с 1. Если вы
используете пакеты, выполните такой же запрос для `keyshift_batch_records_total` с `operation="decrypt_batch"`.

Проверено 27 декабря 2026 с OpenTelemetry для .NET 1.22.0 и Prometheus 3.13.1, метрики передавались по OTLP, период — 12 секунд. В другой системе имена и
функции отличаются, поэтому повторите проверку там: прочитайте одну запись со старого маршрута и убедитесь, что запрос её показал.

## Связь с журналом KMS

Каждый успешный ответ Vault или OpenBao добавляет в спан SDK событие `keyshift.vault.response` с двумя атрибутами:

- `keyshift.vault.operation`: `encrypt`, `decrypt`, `rewrap` или `hmac`;
- `keyshift.vault.request_id`: идентификатор запроса. В журнале KMS это `request.id`.

У одной операции может быть несколько событий: миграция обращается к KMS больше одного раза. Приложение записывает
пользователя и объект вместе со своим трейсом, трейс ведёт к событию, а событие — к записи в журнале KMS.

- **Это не заменяет журнал доступа в приложении.** SDK не знает пользователя, а трейс может не попасть в выборку или быть
  удалён.
- Идентификатор есть, только когда спан SDK записывается. Без него ничего не добавляется, а спаны приложения не меняются
  никогда.
- У неудачного запроса идентификатора нет: Vault и OpenBao не возвращают его вместе с ошибкой. У пакета, в котором неудачна
  только часть элементов, он есть.
- Пакет — один запрос, поэтому у всех его записей общий идентификатор и одна запись в журнале KMS.
- Значение, которое не является UUID, отбрасывается, операция продолжается.
- В метриках идентификатора нет: он уникален для каждого запроса.

## Оповещения

Стоит настроить оповещения: `keyshift.policy.reloads{outcome="rejected"}`, рост `outcome="authentication_failed"` (для пакетов — в `keyshift.batch.records`),
любое значение `keyshift.vault.overloads`, `keyshift.vault.reloads{outcome="failed"}`, который растёт несколько
`TokenRefreshInterval` подряд. Один `failed` во время замены файлов — это нормально. Если он не прекращается, то с
истечением старого сертификата перестанут открываться соединения, а с истечением старого токена — выполняться запросы.
