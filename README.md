# Levante.Keyshift

SDK для .NET 10 и .NET 11: envelope encryption, при котором алгоритм и KMS меняются настройкой, а не переписыванием
бизнес-кода. Первый адаптер — Transit в HashiCorp Vault и OpenBao.

> **Preview.** Независимого аудита не было. Не защищайте этим production-данные без собственной проверки.

## Что даёт

- Каждая запись шифруется своим ключом AES-256-GCM, а этот ключ хранится в записи обёрнутым в KMS.
- Маршрут к ключу выбирает политика по назначению данных. Приложение не знает ни KMS, ни имени ключа.
- Смена KMS или ротация ключа заменяет только обёртку: сами данные не перешифровываются.
- Данные связаны с арендатором, назначением и объектом. Чужой контекст запись не прочитает.
- Запись с неразрешённым маршрутом отклоняется до обращения к сети.

## Быстрый старт

Пакеты пока не опубликованы в NuGet: соберите их командой `dotnet pack Levante.Keyshift.slnx -c Release -o artifacts`.
Как выпускаются версии — [docs/development/release.md](docs/development/release.md).

```csharp
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Vault"));
```

```json
{
  "Keyshift": {
    "Policies": [
      { "Purpose": "profile.email", "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" } }
    ]
  },
  "Vault": {
    "Address": "https://vault.example.invalid:8200",
    "TokenFile": "/vault/secrets/token",
    "Keys": [ { "KeyId": "profile-key", "TransitKeyName": "profile" } ]
  }
}
```

```csharp
var context = EncryptionContext.Create(tenantId, "profile.email", profileId);
byte[] envelope = await encryptor.EncryptAsync(data, context, ct);

using var plaintext = await encryptor.DecryptAsync(envelope, context, ct);
Use(plaintext.Span);
```

Контекст берите из доверенного источника, а не из запроса: SDK не выполняет авторизацию.

## Посмотреть в работе

Нужны Docker и [Aspire CLI](https://aspire.dev/get-started/install-cli/). Команда поднимает Vault и OpenBao с TLS от
временного CA, Vault Agent и демо, которое записывает данные через Vault, переключает маршрут на OpenBao и переносит
запись:

```bash
dotnet run --project samples/Samples.AppHost
```

## Платформы

Пакеты собраны под `net10.0` (LTS) и `net11.0`. Зависимости `Microsoft.Extensions.*` следуют платформе: 10.0.x для
.NET 10, 11.0.x для .NET 11. В .NET 11 часть из них (`Options`, `DependencyInjection.Abstractions`,
`Logging.Abstractions`) входит в саму платформу, поэтому для `net11.0` пакеты их не тянут.

## Пакеты

| Пакет | Назначение |
|---|---|
| `Levante.Keyshift` | Шифрование, миграция, политики |
| `Levante.Keyshift.Vault` | Адаптер Transit |
| `Levante.Keyshift.Abstractions` | Контракты для собственных адаптеров |
| `Levante.Keyshift.Testing` | KMS в памяти и контрактные проверки адаптера. Только для тестов |

## Документация

- [Устройство](docs/architecture/overview.md) и [решения](docs/architecture/decisions/README.md)
- [Настройки](docs/reference/configuration.md), [ошибки](docs/reference/errors.md), [телеметрия](docs/reference/telemetry.md), [формат](docs/reference/format.md)
- [Настройка Vault](docs/operations/vault.md), [миграция](docs/operations/migration.md), [безопасность и ограничения](docs/operations/security.md)
- [Приёмка](docs/development/acceptance.md), [производительность](docs/development/performance.md), [участие](CONTRIBUTING.md), [кодекс поведения](CODE_OF_CONDUCT.md)

## English

Levante.Keyshift is an envelope encryption SDK for .NET 10 and .NET 11. Each record is encrypted with its own AES-256-GCM key, which
is stored next to the data wrapped by a KMS. Policies choose the KMS and the key by data purpose, so you can switch the
KMS or rotate keys without touching business code or re-encrypting payloads. The first adapter supports the Transit
engine of HashiCorp Vault and OpenBao. **Preview: no independent security audit has been done.** Documentation is in Russian.

Лицензия: [Apache-2.0](LICENSE).
