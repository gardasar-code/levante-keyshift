[Русский](errors.ru.md) | **English**

# Errors

The message starts with an `LKS####` code. It contains no context values, key names, tokens or KMS responses.

## Operation failures: `KeyshiftException.Code`

| Code | Value | Retry | What to check |
|---|---|---|---|
| 1001 | `InvalidEnvelope` | No | The record bytes are corrupted or this is not a container |
| 1002 | `UnsupportedFormat` | No | The record was created by a newer SDK version |
| 1003 | `AuthenticationFailed` | No | The data was modified or a different context was passed |
| 2001 | `PolicyViolation` | No | Policy, tenant, size, `Read` list |
| 3001 | `KeyUnavailable` | No | Token permissions, key name, `Keys` list |
| 3002 | `ProviderUnavailable` | Yes | KMS, network, TLS, token file |
| 3003 | `ProviderTimeout` | Yes | KMS load, `OperationTimeout` |
| 3004 | `ProviderRejected` | No | Revoked key version, deleted key, foreign wrapping, `ContextBinding` |
| 4001 | `Overloaded` | Yes | `MaxConcurrency`, `MaxQueueLength`, load |

Decide whether to retry based on `IsTransient`: the adapter has already retried the request itself, so add only infrequent
retries at the job level. Cancellation by the calling code arrives as `OperationCanceledException`.

Batch operations report the same errors, but in `Error` of each record instead of an exception. If the whole KMS request failed, all
its records have the same error. Only cancellation and usage errors are thrown.

Transit responds with `400` to tampering, to a foreign context and to a revoked key version alike. The SDK does not distinguish these cases.

## Usage and configuration errors

| Codes | Type | Where |
|---|---|---|
| 5001–5004 | `ArgumentException` | Context |
| 5005–5006 | `ArgumentException` | Batch limits: 128 records, 32 MiB |
| 5007–5008 | `ArgumentException` | Since 0.2.0. Context of a [search index](../operations/search.md) |
| 5101–5105 | `ArgumentException`, `InvalidOperationException`, `NotSupportedException` | Data key, provider capabilities |
| 5106 | `ArgumentException` | Since 0.2.0. `EncryptStringAsync` and `ComputeStringAsync`: an unpaired surrogate. `DecryptStringAsync`: the data is not UTF-8, read it with `DecryptAsync`. `catch (KeyshiftException)` does not catch it |
| 5200–5217, 5219–5223 | `OptionsValidationException`, `PlatformNotSupportedException` | Policies |
| 5218 | `InvalidOperationException` | Repeated call to `AddKeyshift` |
| 5301–5303 | `ArgumentException`, `KeyNotFoundException` | Test KMS |
| 5401–5413 | `OptionsValidationException` | Transit adapter |
| 5414–5415 | `NotSupportedException`, `ArgumentException` | Transit adapter call |
| 5416 | `OptionsValidationException` | Transit adapter, `CertificateRevocationMode` |
| 5417–5419 | `OptionsValidationException` | Transit adapter, client certificate |
| 5420 | `OptionsValidationException` | Transit adapter, overlapping templates in `Keys` |
| 5421 | `OptionsValidationException` | Transit adapter, strict TLS together with `AllowInsecureHttp` |
| 5422 | `OptionsValidationException` | Transit adapter, a setting with an unknown name or a wrong value |
| 5501 | `ArgumentException` | EF Core: the property is not mapped with `HasEnvelope` |
| 5502 | `InvalidOperationException` | EF Core: unsupported primary key |
| 5503 | `ArgumentException` | EF Core: the purpose in `HasEnvelope` is invalid or already used |
| 5504 | `InvalidOperationException` | EF Core: a call inside a transaction |
| 5505 | `InvalidOperationException` | EF Core: the key of the entity is not known yet |
| 5506 | `InvalidOperationException` | EF Core: the entity belongs to another tenant |
| 5507 | `InvalidOperationException` | EF Core: plaintext in place of an envelope |
