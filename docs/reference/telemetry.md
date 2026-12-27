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
| `keyshift.batch.records` | Counter | `operation`, `outcome`, `provider.id`, `route` |
| `keyshift.migrations` | Counter | `action`: `unchanged`, `rewrapped`, `reencrypted` |
| `keyshift.policy.reloads` | Counter | `outcome`: `applied`, `rejected` |
| `keyshift.vault.request.duration` | Histogram, s | `provider.id`, `operation`, `status` |
| `keyshift.vault.retries` | Counter | `provider.id`, `operation`, `reason`: `backoff`, `token_refresh` |
| `keyshift.vault.overloads` | Counter | `provider.id` |
| `keyshift.vault.reloads` | Counter | `provider.id`, `kind`: `client_certificate`, `token`; `outcome`: `applied`, `failed` |
| `keyshift.vault.tls.info` | Gauge, always 1 | `provider.id`, `tls.mode`: `system_default`, `require_x25519mlkem768`, `none`; `tls.group` |

`route` is `write` if the record is already on the current route, and `read` if it is not yet. The count of
measurements with `operation="decrypt"` and `route="read"` shows how many reads still go to the old KMS. It does not show
records that nobody reads, so it is not enough to
[finish a migration](../operations/migration.md#is-the-migration-finished).

A batch is one measurement of `keyshift.operation.duration` with `operation` `encrypt_batch`, `decrypt_batch` or `migrate_batch` and
without a provider or route: it may use several. If at least one record failed, its `outcome` is `failed_records`. The outcome and route
of each record are in `keyshift.batch.records`, so if you use batches, look at both metrics: for example, reads that still go
to the old KMS are also counted by `keyshift.batch.records{operation="decrypt_batch", route="read"}`. In
`keyshift.vault.request.duration` a batch is one request, and `status="400"` there may mean that only some of its items failed.

A [search index](../operations/search.md) is measured with `operation` `index` or `index_batch` and without `route`: it has no read or
write routes. In the metrics of the Vault adapter its requests are `hmac`.

`status` is the HTTP status code of the attempt, or `connection_error`, `timeout` (the operation deadline has passed) or
`canceled` (canceled by the caller) if there was no response.

`keyshift.vault.retries` counts repeated requests. `backoff` is a retry after a temporary failure, limited by `MaxRetries`.
`token_refresh` is one repeat after a 403, when the file already has a new token; `MaxRetries` does not limit it.

`keyshift.vault.tls.info` shows the requested TLS mode of each provider and the key exchange group of its latest connection.
`tls.group` is `unknown` until the first connection, and always with `system_default`: .NET does not show the group. `none` is a
provider with an `http` address.

`keyshift.vault.reloads` counts reloads of the client certificate and token files. `failed` means that the files are missing,
invalid or do not match each other, and the previous certificate or token stays in use. The first load and unchanged files
are not counted.
The files are checked only during operations, at most once per `TokenRefreshInterval`; the token is also read after a 403. While
the problem stays, every check adds one more `failed`.

An operation creates a `keyshift.{operation}` span with the same attributes. Tenant, purpose, resource and key names do not
get into telemetry. The adapter's HTTP spans are disabled on purpose: the request URL contains the key name.

## Zero or no data

A metric appears in the monitoring system only after its first measurement with these attributes. So until somebody reads from the old route,
`route="read"` is not zero, it is absent. A query over it returns nothing, exactly as it does when the application is stopped or its metrics
are not delivered.

This query for Prometheus tells the cases apart. Replace `7d` with a period in which your data is normally read:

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

| Result | Meaning |
|---|---|
| Above zero | There were reads from the old route. The number is an estimate: look only at whether it is zero |
| `0` | Data was read, but not from the old route |
| Nothing | There were no successful reads, or no data. This says nothing about the old route |

The second part of the sum is needed because `increase` does not see the first read of a new instance: its series starts at 1 at once.
If you use batches, run the same query for `keyshift_batch_records_total` with `operation="decrypt_batch"`.

Checked on 27 December 2026 with OpenTelemetry for .NET 1.22.0 and Prometheus 3.13.1, metrics sent through OTLP, with a period of 12 seconds. In another system
the names and functions differ, so repeat the check there: read one record from the old route and make sure that the query shows it.

## Link to the KMS audit log

Each successful response of Vault or OpenBao adds a `keyshift.vault.response` event to the SDK span, with two attributes:

- `keyshift.vault.operation`: `encrypt`, `decrypt`, `rewrap` or `hmac`;
- `keyshift.vault.request_id`: the identifier of the request. In the KMS audit log it is `request.id`.

One operation can have several events: a migration calls the KMS more than once. The application records the user and the
object together with its trace, the trace leads to the event, and the event to the entry in the KMS log.

- **This does not replace an access log in the application.** The SDK does not know the user, and a trace may be sampled out
  or deleted.
- The identifier exists only when the SDK span is recorded. Without it, nothing is added, and application spans are never
  changed.
- A failed request has no identifier: Vault and OpenBao do not return it with an error. A batch in which only some items failed
  does have one.
- A batch is one request, so all its records share one identifier and one entry in the KMS log.
- A value that is not a UUID is dropped, the operation continues.
- The identifier is not in metrics: it is unique for every request.

## Alerts

Alerts worth setting up: `keyshift.policy.reloads{outcome="rejected"}`, growth of `outcome="authentication_failed"` (for batches, in `keyshift.batch.records`),
any value of `keyshift.vault.overloads`, `keyshift.vault.reloads{outcome="failed"}` that keeps growing for several
`TokenRefreshInterval` in a row. A single `failed` is normal while files are being replaced. A lasting one means that
connections will fail when the old certificate expires, or requests when the old token does.
