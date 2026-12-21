# Levante.Keyshift
**Crypto agility for .NET • Implementation brief 0.1 • 21 декабря 2026**

Независимая библиотека для прикладного шифрования. Сервис может сменить KMS и продолжить читать ранее сохранённые данные. Первый адаптер работает с HashiCorp Vault Transit. Приложение хранит один переносимый бинарный контейнер на объект.

Это комплект для передачи разработчику. Контракты описывают целевой API. Готового SDK и заключения об аудите безопасности в комплекте нет.

## Старт

Передайте агенту всю папку и текст из [PROMPT.md](PROMPT.md). Основное задание находится в [AGENTS.md](AGENTS.md).

| Документ | Что в нём искать |
|---|---|
| [Архитектура](docs/architecture.md) | Границы пакетов, путь данных, нагрузка |
| [Решения](docs/adr.md) | 8 ADR и последствия выбора |
| [Формат v1](docs/format.md) | Protobuf, AAD и обработка ошибок |
| [Контракты](contracts/Api.cs) и [схема](contracts/envelope.proto) | Основа реализации |
| [Transit](docs/transit.md) | API, минимальные права и вопросы оператору |
| [Миграция](docs/migration.md) | Ротация, смена KMS и алгоритма, откат |
| [Безопасность](docs/security.md) | Модель угроз, кэш и телеметрия |
| [Приёмка](tests/acceptance.md) | Проверки и критерии завершения |
| [Пример конфигурации](examples/appsettings.json) | Переход между двумя экземплярами Transit |
| [Публикация](docs/open-source.md) | Имена, лицензирование, политика репозитория и источники |

Название проекта — Levante.Keyshift. Репозиторий — levante-keyshift. Краткое описание для NuGet — “Provider-independent envelope encryption and key migration for .NET”.
