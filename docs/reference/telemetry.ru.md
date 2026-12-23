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
| `keyshift.migrations` | Счётчик | `action`: `unchanged`, `rewrapped`, `reencrypted` |
| `keyshift.policy.reloads` | Счётчик | `outcome`: `applied`, `rejected` |
| `keyshift.vault.request.duration` | Гистограмма, с | `provider.id`, `operation`, `status` |
| `keyshift.vault.retries` | Счётчик | `provider.id`, `operation` |
| `keyshift.vault.overloads` | Счётчик | `provider.id` |

`route` равен `write`, если запись уже на текущем маршруте, и `read`, если ещё нет. Число
измерений с `operation="decrypt"` и `route="read"` показывает, сколько чтений остаётся на старом KMS. Записи, которые никто
не читает, в нём не видны, поэтому для [завершения миграции](../operations/migration.ru.md#закончена-ли-миграция) его
недостаточно.

Операция создаёт спан `keyshift.{operation}` с теми же атрибутами. Арендатор, назначение, объект и имена ключей в телеметрию
не попадают. HTTP-спаны адаптера отключены намеренно: в адресе запроса есть имя ключа.

Стоит настроить оповещения: `keyshift.policy.reloads{outcome="rejected"}`, рост `outcome="authentication_failed"`,
любое значение `keyshift.vault.overloads`.
