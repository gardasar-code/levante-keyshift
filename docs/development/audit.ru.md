**Русский** | [English](audit.md)

# Материалы для независимого аудита

Куда смотреть, что должно выполняться всегда и в чём мы сомневаемся сами. Угрозы и остаточные риски — в
[модели угроз](../architecture/threat-model.ru.md).

## Объём

| Часть | Путь | Почему важна |
|---|---|---|
| Формат | `src/Keyshift/Format`, [format.ru.md](../reference/format.ru.md), `contracts/envelope.proto` | Разбирает недоверенные байты |
| Криптография | `src/Keyshift/Crypto`, `src/Keyshift.Abstractions/SecretKey.cs` | AES-256-GCM, ChaCha20-Poly1305, commitment, AAD |
| Политики | `src/Keyshift/Policies` | Решают, какой ключ разрешён |
| Операции | `src/Keyshift/EnvelopeEncryptor.cs`, `EnvelopeMigrator.cs`, `ProviderCalls.cs` | Порядок проверок |
| Адаптер Vault | `src/Keyshift.Vault` | TLS, токен, разбор ответов KMS |
| Строгий TLS, экспериментальный | `src/Keyshift.Vault.StrictTls`, [ADR-017](../architecture/decisions/adr-017-strict-hybrid-tls.ru.md) | Собственный клиент TLS 1.3 на Bouncy Castle: группа обмена ключами, сертификаты сервера и клиента |
| EF Core, экспериментальный | `src/Keyshift.EntityFrameworkCore`, [ADR-026](../architecture/decisions/adr-026-ef-core.ru.md) | Строит контекст по сущности, сравнивает арендатора |
| Выпуск | `.github/workflows/release.yml`, `build/` | Происхождение пакетов |

Вне объёма: `samples/`, `docs/design/original/`, серверная часть Vault и OpenBao. `Levante.Keyshift.Testing` не
предназначен для production.

## Инварианты

Нарушение любого из них — уязвимость.

| № | Инвариант | Код | Тесты |
|---|---|---|---|
| 1 | DEK случаен и используется только для одних данных | `SecretKey.Generate`, `EnvelopeEncryptor` | `EnvelopeEncryptorTests` |
| 2 | Данные выдаются только после проверки commitment и тега | `EnvelopeCipher.Open` | `EnvelopeEncryptorTests`, `VectorTests` |
| 3 | KMS не вызывается до проверки формата и политики | `EnvelopeEncryptor`, `EnvelopeMigrator` | `EnvelopeEncryptorTests` |
| 4 | Провайдер, ключ и адрес из контейнера не используются напрямую, а только сверяются с политикой | `PolicySnapshot.ResolveRead`, `TransitKeyMap` | `EnvelopeEncryptorTests`, `VaultTransitProviderTests` |
| 5 | Два разных контекста никогда не дают одинаковый AAD | `AssociatedData.Create` | `VectorTests` |
| 6 | Всё, что приняло наше чтение, `Google.Protobuf` читает так же | `EnvelopeReader` | `EnvelopeFuzzTests`, `tests/Tests.Fuzzing` |
| 7 | Операция от начала до конца работает с одним снимком политики | `PolicySnapshotHolder` | `PolicyReloadTests` |
| 8 | Токен уходит только по проверенному соединению, если не включён `AllowInsecureHttp` | `TransitClient`, `StrictTlsConnector` | `TlsTests`, `Tests.Unit.StrictTls` |
| 9 | В сообщениях, метриках и спанах нет секретов, контекста и имён ключей | Весь `src/` | `TelemetryTests`, `LeakTests` |
| 10 | Миграция на другой ключ не меняет данные, nonce, тег и commitment | `EnvelopeMigrator` | `EnvelopeMigratorTests` |
| 11 | Миграция на другой ключ возвращает результат, только если новая обёртка даёт DEK той же записи | `EnvelopeMigrator` | `EnvelopeMigratorTests` |
| 12 | Поисковый индекс зависит от тенанта, назначения и всего значения; само значение в KMS не попадает | `SearchIndexInput`, `SearchIndexer` | `SearchIndexerTests` |
| 13 | Ключ поискового индекса не используется ни маршрутом, ни другим индексом ни в одной политике, в том числе под другим именем или через другого провайдера с тем же адресом. Не обнаруживаются: один сервер под двумя именами хоста и провайдер, который не сообщает адреса ключей | `PolicySnapshot`, `VaultTransitProvider` | `SearchIndexPolicyTests`, `TransitSearchIndexTests` |

Вызывающий код не должен менять переданные буферы, пока операция не завершилась.

## Что просим проверить в первую очередь

1. **Один ключ для двух целей.** DEK напрямую используется и для шифра данных, и для HMAC-SHA256, без вывода ключей. Ключ
   одноразовый, обоснование — в [ADR-012](../architecture/decisions/adr-012-wire-prefix-and-commitment.ru.md). Достаточно ли этого?
2. **Что покрывает commitment.** Он покрывает DEK и контекст, но не nonce и шифротекст: их защищает тег.
3. **Маршрут вне AAD.** Провайдер и имя ключа не аутентифицированы, чтобы менять KMS без перешифрования. Защита — сверка
   с политикой.
4. **Ротация ключа с привязкой.** Transit не поддерживает `associated_data` в `rewrap`, поэтому DEK ненадолго попадает в
   память процесса миграции ([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.ru.md)).
5. **Очистка памяти** в .NET: что остаётся у сборщика мусора, в буферах `HttpClient` и TLS.

## Что уже проверено

| Проверка | Результат |
|---|---|
| Фаззинг, 10 минут | 25 миллионов входов без падений. Один дефект найден и исправлен раньше (#6) |
| Мутационные тесты формата, криптографии и политик | Не меньше 90 %, ниже этого CI падает |
| Claude Security, автоматический скан `src/` ИИ-агентами, 22 декабря 2026 | Одна находка низкого уровня, исправлена (#7). `Levante.Keyshift.Vault.StrictTls` тогда ещё не было |
| CodeQL `security-extended` | На каждом PR |
| Настоящие Vault и OpenBao | [Результаты приёмки](acceptance.ru.md) |

Независимым аудитом это не является. Не проверены: OCSP при TLS платформы, Vault Enterprise, атаки по времени.
Миграция проверена только на PostgreSQL.

## Как запустить

```bash
dotnet test --solution Levante.Keyshift.Tests.slnf -c Release
```

Для интеграционных тестов нужен Docker, команды — в [acceptance.ru.md](acceptance.ru.md). Фаззинг описан в
[tests/Tests.Fuzzing](../../tests/Tests.Fuzzing/README.ru.md), тестовые векторы — в
[tests/vectors](../../tests/vectors/README.ru.md).

О находках сообщайте приватно, как описано в [SECURITY.ru.md](../../SECURITY.ru.md).
