[Русский](telemetry.ru.md) | **English**

# Telemetry

```csharp
builder.Services.AddOpenTelemetry()
    .WithMetrics(x => x.AddMeter(KeyshiftDiagnostics.MeterName, VaultTransitDiagnostics.MeterName))
    .WithTracing(x => x.AddSource(KeyshiftDiagnostics.ActivitySourceName));
```

The SDK uses `System.Diagnostics` and does not depend on OpenTelemetry.

| Metric | Type | Attributes |
|---|---|---|
| `keyshift.operation.duration` | Histogram, s | `operation`, `outcome`, `provider.id`, `route` |
| `keyshift.migrations` | Counter | `action`: `unchanged`, `rewrapped`, `reencrypted` |
| `keyshift.policy.reloads` | Counter | `outcome`: `applied`, `rejected` |
| `keyshift.vault.request.duration` | Histogram, s | `provider.id`, `operation`, `status` |
| `keyshift.vault.retries` | Counter | `provider.id`, `operation` |
| `keyshift.vault.overloads` | Counter | `provider.id` |

`route` is `write` if the record is already on the current route, and `read` if it is not yet. The count of
measurements with `operation="decrypt"` and `route="read"` shows how many reads still go to the old KMS. It does not show
records that nobody reads, so it is not enough to
[finish a migration](../operations/migration.md#is-the-migration-finished).

An operation creates a `keyshift.{operation}` span with the same attributes. Tenant, purpose, resource and key names do not
get into telemetry. The adapter's HTTP spans are disabled on purpose: the request URL contains the key name.

Alerts worth setting up: `keyshift.policy.reloads{outcome="rejected"}`, growth of `outcome="authentication_failed"`,
any value of `keyshift.vault.overloads`.
