**Русский** | [English](comparison.md)

# Сравнение с другими способами шифровать данные

Конвертное шифрование для .NET: Keyshift рядом с Vault Transit, ASP.NET Core Data Protection, AWS Encryption SDK, GoDaddy Asherah,
F23.EnvelopeEncryption и Vellum. Страница помогает выбрать, в том числе не Keyshift. Факты проверены 27 декабря 2026 года по документации
и исходникам версий из таблицы ниже. Код других проектов мы читали, но не запускали.

- «Не проверено» значит, что подтверждённого факта у нас нет, а не что возможности нет.
- Скорость не сравниваем: своих замеров чужих решений у нас нет.
- Нашли ошибку или устаревший факт? [Создайте issue](https://github.com/gardasar-code/levante-keyshift/issues/new/choose).

| Продукт | Версия | Выпущена |
|---|---|---|
| Levante.Keyshift | [0.1.0][nuget-keyshift] | 26 декабря 2026 |
| Transit в HashiCorp Vault и OpenBao напрямую | [Vault 2.2.3][vault-release], [OpenBao 2.7.4][bao-release] | 21 и 17 декабря 2026 |
| ASP.NET Core Data Protection | [11.0.1][d-nuget] | 8 декабря 2026 |
| AWS Encryption SDK for .NET | [5.0.0][w-nuget] | 25 марта 2026 |
| GoDaddy Asherah на C# | [`GoDaddy.Asherah.AppEncryption` 0.12.0][a-nuget] | 6 декабря 2026 |
| GoDaddy Asherah, ядро на Rust с привязкой для .NET | [`GoDaddy.Asherah.Encryption` 0.50.37][n-nuget] | 10 августа 2026 |
| F23.EnvelopeEncryption | [0.4.1][f-nuget] | 4 апреля 2024 |
| Vellum от OkaySire | [0.4.2][v-nuget] | 28 сентября 2026 |

Google Tink в таблицах нет: в его [документации][tink-languages] названы Java, C++, Python, Go и Objective-C, и среди
[его репозиториев][tink-repos] нет версии для .NET.

## Когда Keyshift не подходит

- **Ваши ключи в AWS KMS, Azure Key Vault или Google Cloud KMS.** Готовый адаптер только один: Transit в Vault и OpenBao. Для другого
  KMS [адаптер придётся написать](../samples/Samples.CustomAdapter/README.ru.md) самим.
- **Нужен независимый аудит.** [Его не было](operations/security.ru.md), и готовность к production не заявляется.
- **Вы шифруете большие файлы или потоки.** Поддерживаются только целые объекты до 16 MiB. Файл побольше приложение
  [режет на части](operations/large-objects.ru.md) само, и ротация ключа потом перезаписывает его целиком.
- **Читать нужно и при недоступном KMS, или вызов KMS на каждую запись слишком дорог.** Ключи данных не кешируются. Пакету нужно меньше
  вызовов, но без KMS не обойтись и ему.
- **Нужен поиск по части зашифрованного поля, по диапазону или порядку.** Keyshift находит только в точности равные значения через
  экспериментальный [поисковый индекс](operations/search.ru.md). Он есть в `main`, но **ещё не выпущен**, и раскрывает, какие записи равны.
- **Нужно, чтобы EF Core шифровал сам.** [Пакет для EF Core](operations/ef-core.ru.md) экспериментальный, есть в `main`, но **ещё не выпущен**, и
  шифрование ваш код вызывает явно.
- **Приложение работает на .NET 9 или старше.** Пакетам нужен .NET 10 или 11.
- **Нужен проект с долгой историей или с командой.** Первая стабильная версия вышла 26 декабря 2026 года, и у проекта
  [один сопровождающий](architecture/threat-model.ru.md).

## Сервисы и SDK крупных компаний

| | Keyshift | Transit напрямую | Data Protection | AWS Encryption SDK |
|---|---|---|---|---|
| **Где живёт ключ данных** | У каждой записи свой ключ. Он хранится в записи в обёртке KMS и открыт в процессе на время одной операции | При `encrypt` его нет: [данные уходят на сервер][t-docs]. При [`datakey`][t-datakey] приложение получает ключ и само за него отвечает | Ключи выводятся из главного ключа [набора ключей][d-defaults]. Набор лежит в выбранном вами хранилище и в памяти процесса | У каждого сообщения свой ключ. Он хранится в сообщении, [обёрнутый одним или несколькими ключами][w-keyrings] |
| **Привязка к контексту** | Обязательна: арендатор, назначение и объект | По желанию: [`associated_data` или `context`][t-encrypt] для ключей с выводом | [Строки назначения][d-purpose] обязательны и участвуют в выводе ключа | [По желанию][w-concepts]: пары «имя и значение», в сообщении они открыты. [Отдельный компонент][w-concepts] может сделать их обязательными |
| **Что нужно для чтения записи** | Запись, её контекст, ключ в KMS и маршрут к нему в политике | Шифротекст, тот же контекст, если он был, ключ на сервере | Данные, те же строки назначения и [ключ в наборе][d-keys] | Сообщение и доступ к [любому][w-keyrings] из обернувших его ключей |
| **Какие KMS работают сейчас** | Transit в Vault и OpenBao | Vault, OpenBao | KMS не обязателен. Набор ключей можно защитить через [Azure Key Vault][d-config], [сертификат или Windows DPAPI][d-rest]. Другие: не проверено | [AWS KMS][w-keyrings] или ваши собственные ключи AES и RSA |
| **Смена KMS** | Меняется только обёртка, данные заново не шифруются: [миграция](operations/migration.ru.md) | [`rewrap`][t-api] переводит на новую версию того же ключа. Сам ключ переносится через [`backup` и `restore`][t-api], если для него это разрешено | Между сервисами: не проверено. После ротации в Azure Key Vault [старые версии нужно хранить][d-config] | Клиент [только шифрует и расшифровывает][w-client], поэтому старые сообщения шифруются заново. Новые можно обернуть [сразу несколькими ключами][w-keyrings] |
| **Кеш ключей** | Нет | В приложении нет, если вы сами не храните ключи из `datakey` | Набор ключей [в памяти и обновляется][d-keys] примерно раз в 24 часа | [Кеша ключей данных нет][w-net]. [Иерархический keyring][w-hierarchy] кеширует промежуточные ключи и хранит их в DynamoDB |
| **Пакеты записей** | Чтение и миграция: до 128 записей. Шифрование: столько же с 0.2.0, в 0.1.0 его нет | [Да, `batch_input`][t-encrypt] | [Нет][d-api] | [Нет][w-client] |
| **Потоки** | Нет, объект до 16 MiB | Нет, запрос по умолчанию [до 32 MB][t-docs] | [Нет][d-api] | [В версии для .NET нет][w-net] |
| **Версии .NET** | 10, 11 | Любая: это HTTP API | [.NET 11, .NET Standard 2.0, .NET Framework 4.6.2][d-nuget] | [.NET 6 и новее, .NET Framework 4.8][w-net] |
| **Лицензия** | Apache-2.0 | Vault: [BUSL-1.1][t-license]. OpenBao: [MPL-2.0][t-bao-license] | [MIT][d-nuget] | [Apache-2.0][w-nuget] |
| **Внешний аудит** | Не было | Vault 1.21.0: [открытый отчёт][t-audit] лаборатории ALMOND, работу оплатило французское агентство ANSSI. OpenBao: не проверено | Не проверено | Не проверено. AWS пишет библиотеку [на Dafny, с доказательствами][w-net] |

В OpenBao мы проверили [те же параметры][t-bao] `encrypt`, в остальном опирались на документацию Vault.

## Библиотеки envelope encryption для .NET

У Asherah два пакета. Где они различаются, «C#» — это `GoDaddy.Asherah.AppEncryption`, а «Rust» — `GoDaddy.Asherah.Encryption`.

| | Keyshift | Asherah | F23.EnvelopeEncryption | Vellum |
|---|---|---|---|---|
| **Где живёт ключ данных** | У каждой записи свой ключ, он хранится в ней в обёртке KMS | У каждой записи свой ключ, он обёрнут промежуточным ключом, а тот системным. [Оба лежат в отдельном хранилище][a-design], metastore | [У каждого значения свой ключ][f-service], он обёрнут ключом RSA в Key Vault | Один действующий ключ [на `scope`][v-manager] для многих записей, он обёрнут через Transit. Лежит в хранилище ключей, копия есть в каждой записи |
| **Привязка к контексту** | Обязательна: арендатор, назначение и объект, проверяется вместе с подлинностью данных | Идентификатор раздела выбирает ключ, запись другого раздела отклоняется: [C#][a-partition], [Rust][n-partition]. Связанных данных в AES-GCM нет: [C#][a-gcm], [Rust][n-aad] | [Параметра для контекста нет][f-service]. AES-CBC [без тега подлинности][f-cbc] | Одна строка, `scope`. По умолчанию входит в связанные данные, [можно отключить][v-options] |
| **Что нужно для чтения записи** | Запись, её контекст, ключ в KMS и маршрут к нему в политике | Запись, идентификатор раздела, [metastore][a-metastore] и ключ KMS | Обёрнутый ключ с его идентификатором, значение и [ключ в Key Vault][f-kv] | Запись, её `scope` и ключ Transit. Сначала опрашивается хранилище ключей, но [достаточно и самой записи][v-readme] |
| **Какие KMS работают сейчас** | Transit в Vault и OpenBao | C#: [AWS KMS][a-kms]. Rust: [AWS KMS, AWS Secrets Manager, Vault Transit][n-readme]. OpenBao: не проверено | [Azure Key Vault][f-kv] | [Vault Transit][v-readme]. Пакеты для [AWS][v-aws] и [Azure][v-azure] только занимают имена. OpenBao: не проверено |
| **Смена KMS** | Меняется только обёртка, данные заново не шифруются: [миграция](operations/migration.ru.md) | [Несколько регионов AWS][a-kms] сразу. Другой сервис: не проверено | [Интерфейс][f-port] для вашего сервиса. Операции, которая обернёт ключ заново, нет | [Переобёртка][v-rotation] на новую версию того же ключа. Для другого ключа Transit в хранилище обновляется [одна запись на ключ данных][v-changelog]. Другой сервис: не проверено |
| **Кеш ключей** | Нет | Системные и промежуточные ключи, срок задаёте вы: [C#][a-cache], [Rust][n-readme] | В [коде][f-repo] нет | Ключи данных, [по умолчанию 30 минут][v-options], можно отключить |
| **Пакеты записей** | Чтение и миграция: до 128 записей. Шифрование: столько же с 0.2.0, в 0.1.0 его нет | Нет: [C#][a-session], [Rust][n-session] | Только обёртка ключей, [по запросу на ключ][f-kv] | [Нет][v-api] |
| **Потоки** | Нет, объект до 16 MiB | Нет: [C#][a-session], [Rust][n-session] | [Да][f-streams], в сервисе нижнего уровня: ключ вы оборачиваете и храните сами | [Нет][v-api] |
| **Версии .NET** | 10, 11 | C#: [10, 11 и .NET Standard 2.0][a-nuget]. Rust: [8 и 10][n-nuget] | [.NET 6][f-nuget], [без поддержки][net6] с ноября 2024 года | [8, 9, 10][v-nuget] |
| **Лицензия** | Apache-2.0 | C#: [MIT][a-nuget]. Rust: [Apache-2.0][n-nuget] | [MIT][f-nuget] | [Apache-2.0][v-nuget] |
| **Внешний аудит** | Не было | Не проверено. [В 2019 году][a-post] аудиты были в планах | Не проверено | [Не было][v-security], так пишет сам проект |

Там, где об аудите сказано «не проверено», мы сделали по одному поиску в интернете для Data Protection, AWS Encryption SDK, Asherah и
OpenBao и не нашли опубликованного отчёта. У F23 мы посмотрели только репозиторий. Отчёт может существовать.

## Когда взять другое решение

### Vault Transit напрямую

Подходит, если данные небольшие, их можно отправлять на сервер и вы не собираетесь с этого сервера уходить. Между вами и Vault нет
библиотеки, а прочитать данные можно из любого языка. Привязка к записи и выбор ключа остаются в вашем коде.

Keyshift работает поверх Transit: на сервер уходит только ключ данных, а не сами данные. Поисковый индекс отправляет ещё и хеш значения.

### ASP.NET Core Data Protection

Подходит для cookie, токенов и ссылок с ограниченным сроком. Входит в ASP.NET Core, не требует KMS и сам меняет ключи. Microsoft
пишет, что система [в первую очередь не рассчитана][d-intro] на бессрочное хранение конфиденциальных данных, хотя использовать её так можно.

### AWS Encryption SDK for .NET

Подходит, если ключи в AWS KMS, если те же данные читают приложения на других языках или если одну запись нужно читать любым из
нескольких ключей.

### GoDaddy Asherah

Подходит, если мелких операций много и вызов KMS на каждую слишком дорог или если нужен AWS KMS в нескольких регионах. Цена — metastore:
[без его ключей данные могут стать нечитаемыми][a-metastore], поэтому ему нужны резервные копии.

### F23.EnvelopeEncryption

Подходит, если нужен Azure Key Vault и небольшой код, который легко прочитать. Обратите внимание на [дату последнего выпуска][f-nuget],
версию .NET и [режим AES-CBC][f-cbc]: проверка, что данные не изменили, остаётся за вами.

### Vellum

Подходит, если у вас Vault Transit и .NET 8 или 9, если нужен кеш ключей данных или их хранение [в базе через EF Core][v-readme].

[nuget-keyshift]: https://www.nuget.org/packages/Levante.Keyshift/0.1.0
[vault-release]: https://github.com/hashicorp/vault/tree/v2.2.3
[bao-release]: https://github.com/openbao/openbao/tree/v2.7.4
[t-docs]: https://developer.hashicorp.com/vault/docs/secrets/transit
[t-api]: https://developer.hashicorp.com/vault/api-docs/secret/transit
[t-encrypt]: https://github.com/hashicorp/vault/blob/v2.2.3/builtin/logical/transit/path_encrypt.go#L131-L203
[t-bao]: https://github.com/openbao/openbao/blob/v2.7.4/internal/builtin/logical/transit/path_encrypt.go#L92-L153
[t-datakey]: https://github.com/hashicorp/vault/blob/v2.2.3/builtin/logical/transit/path_datakey.go#L44-L48
[t-license]: https://github.com/hashicorp/vault/blob/v2.2.3/LICENSE
[t-bao-license]: https://github.com/openbao/openbao/blob/v2.7.4/LICENSE
[t-audit]: https://almond.eu/wp-content/uploads/ETR-PUBLIC-Vault.pdf
[d-nuget]: https://www.nuget.org/packages/Microsoft.AspNetCore.DataProtection/11.0.1
[d-intro]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/introduction
[d-defaults]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/default-settings
[d-config]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview
[d-rest]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/implementation/key-encryption-at-rest
[d-keys]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/implementation/key-management
[d-purpose]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/consumer-apis/purpose-strings
[d-api]: https://github.com/dotnet/aspnetcore/blob/v11.0.1/src/DataProtection/Abstractions/src/IDataProtector.cs#L18-L28
[w-nuget]: https://www.nuget.org/packages/AWS.Cryptography.EncryptionSDK/5.0.0
[w-net]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/dot-net.html
[w-concepts]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/concepts.html
[w-keyrings]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/choose-keyring.html
[w-hierarchy]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/use-hierarchical-keyring.html
[w-client]: https://github.com/aws/aws-encryption-sdk/blob/v5.0.0/AwsEncryptionSDK/runtimes/net/Generated/AwsEncryptionSdk/ESDK.cs
[tink-languages]: https://developers.google.com/tink/primitives-by-language
[tink-repos]: https://github.com/orgs/tink-crypto/repositories
[a-nuget]: https://www.nuget.org/packages/GoDaddy.Asherah.AppEncryption/0.12.0
[a-design]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/DesignAndArchitecture.md
[a-partition]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/csharp/AppEncryption/AppEncryption/Envelope/EnvelopeEncryptionJsonImpl.cs#L135
[a-gcm]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/csharp/AppEncryption/Crypto/Engine/BouncyCastle/BouncyAes256GcmCrypto.cs#L27
[a-metastore]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/Metastore.md#disaster-recovery
[a-kms]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/KeyManagementService.md#aws-kms
[a-cache]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/KeyCaching.md
[a-session]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/csharp/AppEncryption/AppEncryption/Session.cs#L29-L38
[a-post]: https://www.godaddy.com/resources/news/asherah-opensource-app-encryption-sdk
[n-nuget]: https://www.nuget.org/packages/GoDaddy.Asherah.Encryption/0.50.37
[n-readme]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah-dotnet/README.md#configuration
[n-aad]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah/src/aead.rs#L35-L42
[n-partition]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah/src/session.rs#L404
[n-session]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah-dotnet/src/GoDaddy.Asherah.Encryption/IAsherahSession.cs
[f-nuget]: https://www.nuget.org/packages/F23.EnvelopeEncryption/0.4.1
[f-repo]: https://github.com/feature23/EnvelopeEncryption/tree/374f3e8a661847bc977d5a1ff259182afcaa7ed1
[f-service]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/IEnvelopeEncryptionService.cs
[f-cbc]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/AesCbcContentEncryptionService.cs
[f-streams]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/IContentEncryptionService.cs#L42-L69
[f-kv]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption.KeyVault/KeyVaultContentKeyEncryptionService.cs
[f-port]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/IContentKeyEncryptionService.cs
[net6]: https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core
[v-nuget]: https://www.nuget.org/packages/Vellum.Core/0.4.2
[v-readme]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/README.md
[v-options]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/src/Vellum.Core/VellumOptions.cs
[v-manager]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/src/Vellum.Abstractions/IDekManager.cs
[v-api]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/src/Vellum.Abstractions/IPayloadEncryptor.cs
[v-changelog]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/CHANGELOG.md#040--2026-09-25
[v-rotation]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/docs/kek-rotation.md
[v-aws]: https://www.nuget.org/packages/Vellum.AwsKms
[v-azure]: https://www.nuget.org/packages/Vellum.AzureKeyVault
[v-security]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/SECURITY.md?plain=1#L40
