**Русский** | [English](README.md)

# Levante.Keyshift

[![NuGet](https://img.shields.io/nuget/vpre/Levante.Keyshift?label=NuGet)](https://www.nuget.org/packages/Levante.Keyshift)
[![CI](https://img.shields.io/github/actions/workflow/status/gardasar-code/levante-keyshift/ci.yml?branch=main&label=CI)](https://github.com/gardasar-code/levante-keyshift/actions/workflows/ci.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.scorecard.dev%2Fprojects%2Fgithub.com%2Fgardasar-code%2Flevante-keyshift%3Fsource%3Dbadge&query=%24.score&label=OpenSSF%20Scorecard)](https://scorecard.dev/viewer/?uri=github.com/gardasar-code/levante-keyshift%3Fsource%3Dbadge)
[![OpenSSF Best Practices](https://img.shields.io/cii/level/18684?label=OpenSSF%20Best%20Practices)](https://www.bestpractices.dev/projects/18684)
[![Лицензия: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/gardasar-code/levante-keyshift/blob/main/LICENSE)

SDK для .NET 10 и .NET 11: envelope encryption с ротацией ключей и crypto agility. KMS и ключ меняются настройкой, а не
переписыванием бизнес-кода. Первый адаптер — Transit в HashiCorp Vault и OpenBao.

> **Независимого аудита не было.** Не защищайте этим production-данные без собственной проверки.

Сайт и документация: [dargan.org/levante-keyshift](https://dargan.org/levante-keyshift/ru/).

## Что даёт

- Каждая запись шифруется своим 256-битным ключом, а этот ключ хранится в записи обёрнутым в KMS.
- Маршрут к ключу выбирает политика по назначению данных. Приложение не знает ни KMS, ни имени ключа.
- Смена KMS или ротация ключа заменяет только обёртку: сами данные не перешифровываются.
- В каждой записи есть версия формата и номер алгоритма. По умолчанию это AES-256-GCM. ChaCha20-Poly1305 можно использовать для
  [второго слоя с другим шифром](docs/operations/two-ciphers.ru.md).
- Данные связаны с арендатором, назначением и объектом. Чужой контекст запись не прочитает.
- До 128 записей с одним ключом читаются или переносятся в другой KMS [одним пакетом](docs/architecture/overview.ru.md#много-записей-сразу):
  один запрос к KMS на шаг вместо запроса на каждую запись. С версии 0.2.0 пакетом можно и шифровать.
- Экспериментально, с версии 0.2.0: [поиск по точному значению](docs/operations/search.ru.md) и уникальность зашифрованного поля через индекс,
  ключ которого остаётся в KMS. По индексу видно, какие записи равны, поэтому он подходит не каждому полю.
- Запись с неразрешённым маршрутом отклоняется до обращения к сети.

## Что охватывает проект

| | Записи в вашем хранилище | Соединение с KMS | Данные для партнёра |
|---|---|---|---|
| **Что установить** | `Levante.Keyshift` и `Levante.Keyshift.Vault` | Ещё `Levante.Keyshift.Vault.StrictTls` | Пакета нет: [руководство](docs/operations/exchange.ru.md) и пример с оригинальным `age` |
| **Что вы получаете** | У каждой записи свой ключ, и открывается она только в своём контексте. KMS и ключ меняются без нового шифрования данных | В режиме `RequireX25519MLKEM768`: TLS 1.3 с этой гибридной группой или никакого соединения | Файл для гибридного ключа партнёра, ML-KEM-768 и X25519. Неполная выгрузка не получит итоговое имя |
| **Где это кончается** | В памяти приложения и у того, кому доступен ключ в KMS | Только Vault и OpenBao и только до прокси, если TLS заканчивается на нём. У базы данных, других сервисов и входящих соединений остаётся свой TLS | У партнёра: ни срока действия, ни отзыва. Отправителя `age` не подтверждает |
| **Статус** | Стабильно с 0.1.0 | Экспериментально | Руководство и пример, в пакеты не входит |

Постквантовых подписей нет. Что меняет квантовый компьютер для каждого слоя: [постквантовая готовность](docs/operations/security.ru.md#постквантовая-готовность).

## Быстрый старт

```bash
dotnet add package Levante.Keyshift
dotnet add package Levante.Keyshift.Vault
```

```csharp
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Vault"));
```

В `appsettings.json`. Сначала для Vault нужны ключ Transit и файл с токеном: [по шагам с локальным Vault](docs/getting-started.ru.md), [для рабочей среды](docs/operations/vault.ru.md).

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
using System.Text;
using Levante.Keyshift;

public sealed class EmailProtector(IEnvelopeEncryptor encryptor)
{
    public Task<byte[]> EncryptAsync(Guid tenantId, string profileId, string email, CancellationToken ct) =>
        encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, profileId), ct);

    public async Task<string> DecryptAsync(Guid tenantId, string profileId, byte[] envelope, CancellationToken ct)
    {
        using var email = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, profileId), ct);
        return Encoding.UTF8.GetString(email.Span);
    }

    private static EncryptionContext CreateContext(Guid tenantId, string profileId) =>
        EncryptionContext.Create(tenantId, "profile.email", profileId);
}
```

С версии 0.2.0 преобразование делают `EncryptStringAsync` и `DecryptStringAsync`: они очищают свою временную копию и отклоняют повреждённую строку.

Зарегистрируйте класс в DI и храните конверт вместо адреса. Контекст берите из доверенного источника, а не из запроса: SDK не выполняет авторизацию.

## Посмотреть в работе

Нужны .NET 11 SDK, среда выполнения .NET 10, Docker и [Aspire CLI](https://aspire.dev/get-started/install-cli/). Команда поднимает Vault и OpenBao с TLS от
временного CA, Vault Agent и демо, которое записывает данные через Vault, переключает маршрут на OpenBao и переносит
запись:

```bash
dotnet run --project samples/Samples.AppHost
```

Та же команда запускает [веб-приложение с PostgreSQL](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.WebDemo/README.ru.md) на http://localhost:5280: зашифрованный столбец, фоновый перенос и
проверка доступности KMS.

Без Docker и Aspire: демо на пакетах из nuget.org, вместо настоящих KMS — KMS в памяти.

```bash
dotnet run --project samples/Samples.PackageDemo
```

Испытать опубликованную версию с настоящими серверами до обновления: [приложение с Vault, OpenBao и PostgreSQL](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.PackageTrial/README.ru.md).
Под нагрузкой оно меняет ключ, отзывает токен, замораживает Vault и переносит записи в OpenBao.

Как написать адаптер для другой KMS: [пример с тестами и шагами](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.CustomAdapter/README.ru.md).

Как передать часть данных партнёру без доступа к вашему KMS: [руководство](docs/operations/exchange.ru.md) и
[пример](samples/Samples.PartnerExport/README.ru.md), который шифрует выгрузку через `age` с гибридным ключом.

Как хранить файлы больше 16 MiB: [руководство](docs/operations/large-objects.ru.md) и
[пример](samples/Samples.LargeObjects/README.ru.md), который режет их на обычные записи с манифестом.

## Платформы

Пакеты собраны под `net10.0` (LTS) и `net11.0`. Зависимости `Microsoft.Extensions.*` следуют платформе: 10.0.x для
.NET 10, 11.0.x для .NET 11. В .NET 11 часть из них (`Options`, `DependencyInjection.Abstractions`,
`Logging.Abstractions`) входит в саму платформу, поэтому для `net11.0` пакеты их не тянут.

Native AOT поддерживается, кроме `Levante.Keyshift.Vault.StrictTls` и `Levante.Keyshift.EntityFrameworkCore`: [что проверено](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/development/acceptance.ru.md#native-aot).

## Пакеты

| Пакет | Назначение |
|---|---|
| `Levante.Keyshift` | Шифрование, миграция, политики |
| `Levante.Keyshift.Vault` | Адаптер Transit |
| `Levante.Keyshift.Vault.StrictTls` | Экспериментальный. Отклоняет соединение с KMS без гибридной группы `X25519MLKEM768` |
| `Levante.Keyshift.EntityFrameworkCore` | Экспериментальный, с версии 0.2.0. Шифрует [свойства сущностей EF Core](docs/operations/ef-core.ru.md) пакетами |
| `Levante.Keyshift.Abstractions` | Контракты для собственных адаптеров |
| `Levante.Keyshift.Testing` | KMS в памяти и контрактные проверки адаптера. Только для тестов |

## Документация

- [Начало работы](docs/getting-started.ru.md): первая зашифрованная запись с локальным Vault, по шагам. [Тестирование приложения](docs/testing.ru.md)
- [Сравнение](docs/comparison.ru.md) с Vault Transit, Data Protection, AWS Encryption SDK, Asherah, F23 и Vellum
- [Устройство](docs/architecture/overview.ru.md) и [решения](docs/architecture/decisions/README.ru.md)
- До первой записи: [выбор контекста](docs/operations/context.ru.md), [шифрование существующих данных](docs/operations/plaintext.ru.md), [переход с другой библиотеки](docs/operations/from-another-library.ru.md), [Entity Framework Core](docs/operations/ef-core.ru.md), [поиск по зашифрованному полю](docs/operations/search.ru.md)
- [Настройки](docs/reference/configuration.ru.md), [ошибки](docs/reference/errors.ru.md), [телеметрия](docs/reference/telemetry.ru.md), [формат](docs/reference/format.ru.md), [совместимость](docs/reference/compatibility.ru.md)
- [Настройка Vault](docs/operations/vault.ru.md), [Kubernetes с Vault Agent](docs/operations/kubernetes.ru.md), [проверка доступности KMS](docs/operations/health.ru.md), [миграция](docs/operations/migration.ru.md), [резервные копии KMS](docs/operations/kms-backup.ru.md), [удаление данных арендатора](docs/operations/tenant-deletion.ru.md), [безопасность и ограничения](docs/operations/security.ru.md), [модель угроз](docs/architecture/threat-model.ru.md)
- [Приёмка](docs/development/acceptance.ru.md), [производительность](docs/development/performance.ru.md), [участие](CONTRIBUTING.ru.md), [кодекс поведения](CODE_OF_CONDUCT.ru.md)

Лицензия: [Apache-2.0](LICENSE).
