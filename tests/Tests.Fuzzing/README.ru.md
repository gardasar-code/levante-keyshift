**Русский** | [English](README.md)

# Фаззинг

Ищет входные данные, на которых ломается разбор недоверенного ввода. Входы создаёт AFL++, покрытие кода ему сообщает
SharpFuzz.

| Цель | Код | Что считается находкой |
|---|---|---|
| `envelope` | `EnvelopeReader` | Любое исключение, кроме `EnvelopeFormatException`; поле, которое эталонный кодек protobuf читает иначе |
| `transit` | `TransitJson`: `ciphertext` и `plaintext` | Любое исключение, кроме `KeyProviderException`; значение, которое `JsonDocument` читает иначе; байты ключа, оставшиеся в буфере после отказа |

```bash
tests/Tests.Fuzzing/fuzz.sh transit 600   # цель и секунды; нужен Docker
```

Если находки есть, код выхода равен 1. Посмотреть исключение для сохранённого входа:

```bash
dotnet run --project tests/Tests.Fuzzing -c Release -- transit --replay artifacts/fuzzing/transit/out/default/crashes
```

Находка исправляется вместе с тестом, в котором есть её вход. Те же цели выполняются в быстрых тестах: по 50 000
повторяемых мутаций на каждую. Так они проверяются на всех платформах без AFL++.

Workflow [`Fuzzing`](../../.github/workflows/fuzzing.yml) каждую неделю выполняет обе цели по 30 минут, а в pull request, который
меняет фаззер, — по минуте. Найденные входы лежат в артефакте `fuzzing-<цель>` упавшего запуска.

## Тесты свойств

`EnvelopePropertyTests` и `TransitJsonPropertyTests` выполняются в быстрых тестах и используют
[FsCheck](https://fscheck.github.io/FsCheck/). Фаззер ищет плохой ввод, который принимается; тесты свойств проверяют, что
хороший ввод читается без изменений. Конверт читается с теми же полями, с которыми записан, а ключ из ответа Transit не
зависит от экранирования в JSON.

Входы в каждом запуске новые. При падении печатаются вход и seed последнего шага. Чтобы повторить его, замените
`QuickCheckThrowOnFailure()` на `Check(Config.QuickThrowOnFailure.WithReplay(seed1, seed2, size))`.

Цель `transit` сравнивает значения только для строгого JSON. `TransitJson` останавливается на нужном значении и не
проверяет остаток тела.
