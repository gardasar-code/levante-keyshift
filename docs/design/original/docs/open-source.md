# Подготовка публичного проекта

Levante — отсылка к восточному побережью Испании. Keyshift передаёт идею управляемой смены ключей. Для внешнего README достаточно названия и назначения. Не включать личную историю, адреса, рабочие проекты или имена клиентов. Проверка точных строк levante-keyshift на GitHub и Levante.Keyshift в NuGet 21 декабря 2026 года не показала совпадений. Это не регистрация и не юридическая проверка.

До первой публичной версии владелец подтверждает название, право публикации, автора и лицензию. Как исходный вариант рассмотреть Apache-2.0 с явными условиями патентной лицензии. В комплекте лицензия не назначена. Не публиковать автоматически. Подготовить LICENSE, SECURITY.md с приватным каналом сообщения об уязвимостях, CONTRIBUTING.md, CHANGELOG, совместимость форматов, воспроизводимую сборку, SBOM, сканирование секретов и зависимостей. Разделить версии NuGet, wire и ключей. Избегать заявлений об аудите, сертификации или постквантовой защищённости без подтверждения.

## Первоисточники для реализации

- [NIST CSWP 39 — Crypto Agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [Transit HTTP API и правила доступа](https://developer.hashicorp.com/vault/api-docs/secret/transit)
- [Vault Transit и цикл ключей](https://developer.hashicorp.com/vault/docs/secrets/transit)
- [Vault Agent file sink](https://developer.hashicorp.com/vault/docs/agent-and-proxy/autoauth/sinks/file)
- [Envelope encryption](https://cloud.google.com/kms/docs/envelope-encryption)
- [.NET 10 AesGcm](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm?view=net-10.0)
- [Asherah C#](https://github.com/godaddy/asherah/tree/main/csharp/AppEncryption)
- [Asherah FFI](https://github.com/godaddy/asherah-ffi)
