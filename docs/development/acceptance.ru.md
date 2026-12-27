**Русский** | [English](acceptance.md)

# Приёмка

CI запускает эти наборы при каждом изменении кода, а выпуск повторяет все, кроме мутаций. Серверы — HashiCorp Vault 2.2.3 и
OpenBao 2.7.4 в контейнерах.

| Набор | Команда | Docker | Пройден, если |
|---|---|---|---|
| Быстрые | `dotnet test --solution Levante.Keyshift.Tests.slnf -c Release` | Нет | Ни один тест не упал на `net10.0` и `net11.0`. Пропущенный тест называет причину: например, macOS не читает CRL |
| Интеграция | `dotnet test --project tests/Tests.Aspire -c Release` | Да | Ни один тест не упал |
| EF Core | `dotnet tool restore`, затем `dotnet test --project tests/Tests.EntityFrameworkCore -c Release` | Да | Ни один тест не упал на `net10.0` и `net11.0` |
| Пакеты | `dotnet test --project tests/Tests.Package -c Release` | Нет | Ни один тест не упал |
| Мутации | `dotnet stryker` в `tests/Tests.Unit.Core` | Нет | Не меньше 90 % для формата, криптографии и политик |

Перед проверкой пакетов нужен `dotnet pack`. Один пункт можно запустить так: `-- --filter-trait "Acceptance=T10"`.

| ID | Проверено | Где |
|---|---|---|
| T01 | Оба контейнера эталона, UUID в сетевом порядке, `ñ` | `VectorTests` |
| T02 | 0, 1 байт, 16 MiB; на байт больше — отказ до KMS | `EnvelopeEncryptorTests` |
| T03 | Две записи одного объекта имеют разные ключи | `EnvelopeEncryptorTests` |
| T04 | Подмена контекста и каждого защищённого поля | `EnvelopeEncryptorTests`, `EnvelopeMigratorTests` |
| T05 | Некорректный protobuf: нет вызова KMS и лишней памяти | `EnvelopeReaderTests`, `EnvelopeEncryptorTests` |
| T06 | Чужие провайдер, ключ и пара, разделители пути: отказ до HTTP | `EnvelopeEncryptorTests`, `VaultTransitProviderTests` |
| T07 | Обёртка из другой записи не выдаёт данные | `EnvelopeEncryptorTests` |
| T08 | Отмена, 3xx, 400, 403, 404, 429, 5xx, тайм-аут, испорченные ответы | `TransitErrorTests` на HTTP-сервере в процессе |
| T09 | Замена токена, два провайдера параллельно, токен от Vault Agent | `TokenFileTests`; `AccessTests`, `AgentTests` на реальных серверах |
| T10 | Ротация ключа, данные те же побайтно | `EnvelopeMigratorTests`, `VaultTransitProviderTests`; `MigrationTests` на реальных серверах |
| T11 | Одинаковые имена ключей, чтение без исходного KMS | `EnvelopeMigratorTests`; `MigrationTests` в обе стороны; `StoppedSourceTests` с остановкой исходного контейнера на полпути |
| T12 | Откат записи и повторная миграция | `EnvelopeMigratorTests` |
| T13 | Конфликт CAS: чужое изменение сохраняется | `EnvelopeMigratorTests`; `DatabaseMigrationTests` на транзакциях PostgreSQL |
| T14 | Смена политики под нагрузкой, отказ невалидной | `PolicyReloadTests` |
| T15 | Нет маркеров в журналах, метриках, спанах, исключениях; буферы обнулены | `TelemetryTests`, `LeakTests`, `SensitiveBufferTests`, `SecretKeyTests` |
| T16 | Роль приложения не управляет ключами, без `encrypt` запись не проходит | `AccessTests` на реальных серверах |
| T17 | Установка из локального feed на `net10.0` и `net11.0`, чтение в новом процессе | `CleanInstallTests` |
| T18 | Сбой до сохранения: прежняя запись цела | `EnvelopeMigratorTests`; `DatabaseMigrationTests` с обрывом сеанса до фиксации |

## Сверх T01–T18

На реальных серверах все проверки идут по TLS с CA, созданным на время прогона.

| Проверено | Где |
|---|---|
| Поисковый индекс: не меняется после ротации ключа, роль только с `hmac`, удаление одного тенанта, замена ключа на PostgreSQL, пока другие пишут | `SearchIndexTests` на реальных серверах; `SearchIndexerTests`, `TransitSearchIndexTests` |
| Соединение с сертификатом от настроенного CA; отказ без CA, с чужим CA, с просроченным сертификатом, с сертификатом на другое имя, при `https` на HTTP-порт | `TlsTests` на реальных серверах; `TlsTests` в `Tests.Unit.Vault` на сервере в процессе |
| Клиентский сертификат (mTLS): соединение, отказ без него и с сертификатом чужого CA; замена файлов без перезапуска | `TlsTests` на реальных серверах; `ClientCertificateTests` на сервере в процессе |
| Группа обмена ключами TLS: `X25519MLKEM768` с сервером, который предлагает только её или вместе с другими, `X25519` с сервером без неё; `net10.0` и `net11.0` с OpenSSL 3.5 | `TlsGroupTests` в контейнерах, `tests/Tests.Unit.Vault/tls-groups.sh`; в быстром наборе пропускаются, если OpenSSL старее или его нет |
| Строгий TLS (ADR-017): предлагаются и подтверждаются только `X25519MLKEM768` и TLS 1.3; сервер без группы, с неверным сертификатом или с прерванным handshake не получает ни запроса, ни второй попытки; прокси, перенаправление, отмена на каждом этапе, изоляция от других соединений | `Tests.Unit.StrictTls` с сервером Bouncy Castle в процессе на каждой ОС из CI; всё это без пропусков и с сервером OpenSSL в `tests/Tests.Unit.Vault/tls-groups.sh`; `TlsTests` на реальных серверах |
| EF Core (ADR-026): один вызов KMS на страницу, нет открытых данных в базе, трекере и журнале, чужой и перенесённый контейнер не читается, отказы до вызова KMS, повтор и конфликт без нового вызова; то же со скомпилированной моделью | `Tests.Unit.EntityFrameworkCore` без базы; `Tests.EntityFrameworkCore` на PostgreSQL с EF Core 10 и 11; `DemoTests` с Vault и OpenBao |
| Vault Agent входит по AppRole, заменяет истёкший токен, SDK продолжает читать | `AgentTests` |
| `request_id` из спана SDK находит запись в журнале KMS | `AuditTests` на реальных серверах |
| Память на операцию ядра не выходит за предел на обеих платформах | `CoreAllocationTests` |
| `X-Vault-Namespace`: ключ в namespace, отказ без namespace, вложенный namespace | `NamespaceTests` на OpenBao |

## Native AOT

`tests/Tests.Aot/native-aot.sh` публикует небольшое приложение с `Levante.Keyshift` и `Levante.Keyshift.Vault` для `net10.0` и
`net11.0` и запускает его с Vault и OpenBao по TLS, с OpenBao — с клиентским сертификатом. CI делает это на Linux x64.

- При публикации нет предупреждений о trimming и AOT, а в приложении нет привязки настроек через рефлексию.
- Настройки берутся из JSON и командной строки: списки, перечисления, флаги, интервалы времени, адреса. Двенадцать неверных
  настроек отклоняются при старте с ожидаемым кодом, в том числе опечатка в имени и значение на месте секции.
- Запись, чтение, чтение пакетом, смена маршрута записи без перезапуска, миграция на второй сервер по одной записи и пакетом, поисковый индекс.

Не проверено: Windows, musl (Alpine) и Linux arm64 в CI, Vault Agent, сертификат сервера, которому нет доверия, предел
16 MiB, производительность. Приложение использует проекты репозитория, а не пакеты. Компилируется только
тот код, который использует это приложение. Остальные публичные методы проверяют анализаторы при сборке пакетов.
`Levante.Keyshift.Vault.StrictTls` не заявляет совместимость с AOT, потому что её не заявляет Bouncy Castle, и не проверяется.
`Levante.Keyshift.EntityFrameworkCore` тоже её не заявляет, причина — сам EF Core.
`Levante.Keyshift.Testing` тоже не проверяется.

## Границы проверки

- Миграция проверена только на PostgreSQL 18 и на небольших таблицах. Другие базы и долгие прогоны не проверялись.
- Реальные серверы работали в режиме разработки: хранение в памяти, журнал аудита только в `AuditTests`. TLS включён. CA стенда не
  публикует CRL и OCSP, поэтому отзыв проверен только на поддельных серверах: по CRL, а для строгого TLS
  и по OCSP. На macOS вместо этого отзыв для строгого TLS проверен на сайтах публичных CA (`PublicSiteTests`).
- Namespaces проверены на OpenBao. В Vault Enterprise SDK не проверялся.
- Очистка копий, которые создают сборщик мусора, HTTP и TLS, не проверяется.
- Независимого аудита безопасности не было.
