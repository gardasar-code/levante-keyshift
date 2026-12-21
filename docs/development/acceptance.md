# Приёмка

Прогон 21 декабря 2026 года: macOS 27.2 (arm64), .NET SDK 10.0.405, Docker 29.8.2, HashiCorp Vault 2.2.2, OpenBao 2.7.4.

| Набор | Команда | Docker | Результат |
|---|---|---|---|
| Быстрые | `dotnet test --solution Levante.Keyshift.Tests.slnf -c Release` | Нет | 240 из 240 |
| Интеграция | `dotnet test --project tests/Tests.Aspire -c Release` | Да | 17 из 17 |
| Пакеты | `dotnet test --project tests/Tests.Package -c Release` | Нет | 5 из 5 |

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
| T09 | Замена токена, два провайдера параллельно | `TokenFileTests`; `AccessTests` на реальных серверах |
| T10 | Ротация ключа, данные те же побайтно | `EnvelopeMigratorTests`, `VaultTransitProviderTests`; `MigrationTests` на реальных серверах |
| T11 | Одинаковые имена ключей, чтение без исходного KMS | `EnvelopeMigratorTests`; `MigrationTests` в обе стороны |
| T12 | Откат записи и повторная миграция | `EnvelopeMigratorTests` |
| T13 | Конфликт CAS: чужое изменение сохраняется | `EnvelopeMigratorTests`, хранилище в памяти |
| T14 | Смена политики под нагрузкой, отказ невалидной | `PolicyReloadTests` |
| T15 | Нет маркеров в журналах, метриках, спанах, исключениях; буферы обнулены | `TelemetryTests`, `LeakTests`, `SensitiveBufferTests`, `SecretKeyTests` |
| T16 | Роль приложения не управляет ключами, без `encrypt` запись не проходит | `AccessTests` на реальных серверах |
| T17 | Установка из локального feed, чтение в новом процессе | `CleanInstallTests` |
| T18 | Сбой до сохранения: прежняя запись цела | `EnvelopeMigratorTests` |

## Границы проверки

- В T11 «выключенный KMS» — это недоступный адрес. Контейнер исходного сервера не останавливался.
- В T13 и T18 хранилище имитируется. С настоящей базой данных миграция не проверялась.
- Реальные серверы работали в режиме разработки по HTTP. TLS с собственным CA проверен на сервере в процессе (`TlsTests`).
- Файл токена менял тест. С самим Vault Agent и `X-Vault-Namespace` на настоящем сервере SDK не проверялся.
- Очистка копий, которые создают сборщик мусора, HTTP и TLS, не проверяется.
- Независимого аудита безопасности не было.
