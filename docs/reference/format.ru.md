**Русский** | [English](format.md)

# Wire v1

Один объект — ровно один контейнер. Границу объекта задаёт хранилище или транспорт. Схема:
[envelope.proto](../../contracts/envelope.proto). Следующие версии SDK продолжат его читать: [совместимость](compatibility.ru.md).

## Строение

`4B 53 01 00` (`KS`, мажорная версия 1, резерв 0), затем сообщение protobuf `Envelope`.

| Поле | Условие |
|---|---|
| 1 `format_version` | Обязательно, равно 1 |
| 2 `algorithm_id` | Обязательно. 1 — AES-256-GCM, 2 — ChaCha20-Poly1305 ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)). Ключ у обоих 256 бит |
| 3 `provider_id`, 4 `key_id` | Обязательны, ASCII `[a-z][a-z0-9-]{0,62}` |
| 5 `wrapped_dek` | Обязательно, 1–16384 байт. Для Transit — UTF-8 строки `vault:vN:…` |
| 6 `nonce`, 8 `tag` | Обязательны, ровно 12 и 16 байт |
| 7 `ciphertext` | 0–16 MiB. Отсутствие означает пустые данные, явная нулевая длина допустима |
| 9 `key_commitment` | Обязательно, 32 байта |

Весь контейнер не больше 17 MiB. Размеры проверяются до выделения памяти.

## Строгий разбор

Отклоняются: дубликаты и неизвестные поля, неверный wire type, varint в неминимальной форме или длиннее
5 байт, значение больше `uint32`, обрывы и лишние байты, отсутствие обязательного поля. Порядок полей при
чтении не проверяется. Запись всегда идёт по возрастанию номеров, пустой `ciphertext` опускается.

Неизвестные версия или алгоритм дают `UnsupportedFormat`, остальные нарушения — `InvalidEnvelope`. Версия и алгоритм записаны первыми и
проверяются сразу после чтения, поэтому запись более нового формата не примут за повреждённую.

## AAD

Конкатенация, все числа uint32 big-endian:

1. ASCII `LKS1`.
2. `format_version`, `algorithm_id`.
3. TenantId, 16 байт в сетевом порядке: `Guid.ToByteArray(bigEndian: true)`.
4. `LP(Purpose)`, `LP(ResourceId)`, где `LP` — длина UTF-8 и сами байты.

Каждая строка занимает 1–256 байт UTF-8. `Guid.Empty` запрещён. UTF-8 строгий: одиночный суррогат
отклоняется. Unicode **не нормализуется**: составная и разложенная формы `é` — разные контексты, приложение
обязано передавать одну и ту же форму.

Маршрут и `wrapped_dek` в AAD не входят, поэтому смена KMS не меняет данные. `EnvelopeFormat.ReadUnverifiedRoute` возвращает маршрут без
обращения к KMS, а `EnvelopeFormat.ReadUnverifiedWrappedKey` (начиная с 0.2.0) — `wrapped_dek` как есть. Оба значения не аутентифицированы. Для Transit метод
`VaultTransitCiphertext.TryReadUnverifiedKeyVersion` (начиная с 0.2.0) читает номер `N` из `vault:vN:…`
([ADR-023](../architecture/decisions/adr-023-key-version-in-record.ru.md)).

## Привязка в KMS

Если ключ в KMS привязан к контексту (`ContextBinding`), KMS тоже проверяет SHA-256 от AAD: адаптер Vault передаёт его как
`associated_data` ([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.ru.md)). В режиме `KeyTemplate` вместо `{tenant}` в
`KeyId` подставляются 32 шестнадцатеричные цифры TenantId в нижнем регистре. Оба правила так же неизменны, как Wire v1.

## Key commitment

`HMAC-SHA256(key: DEK, data: "LKS1-commit" || AAD)`. Сравнивается за постоянное время до расшифровки.

## Поисковый индекс

[Поисковый индекс](../operations/search.ru.md) не входит в контейнер: приложение хранит его рядом. Он так же неизменен, как Wire v1,
и занимает 32 байта:

`HMAC-SHA256(key: ключ индекса, data: SHA-256("LKS1-index" || TenantId || LP(Purpose) || LP(значение)))`

TenantId и `LP` те же, что в AAD, но значение может быть пустым и не ограничено 256 байтами. KMS получает только SHA-256. Имя индекса из
политики во входные данные не входит. Transit всегда считает версией 1 ключа и алгоритмом `sha2-256`.

## Эталон

[tests/vectors/vector.json](../../tests/vectors/vector.json) и `vector.chacha20.json` рядом, а также `vector.search-index.json` для поискового индекса содержат только публичные тестовые ключи.
Воспроизведение описано в [tests/vectors/README.md](../../tests/vectors/README.ru.md).
