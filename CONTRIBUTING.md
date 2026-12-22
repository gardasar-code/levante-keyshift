# Участие в разработке

Нужны .NET SDK 10 и, для интеграционных тестов, Docker и [Aspire CLI](https://aspire.dev/get-started/install-cli/).

```bash
dotnet restore Levante.Keyshift.slnx
dotnet build Levante.Keyshift.slnx -c Release
dotnet test --solution Levante.Keyshift.Tests.slnf -c Release   # быстрые, без Docker
dotnet test --project tests/Tests.Aspire -c Release             # Vault и OpenBao в контейнерах
dotnet pack Levante.Keyshift.slnx -c Release -o artifacts
build/sbom.sh artifacts                                         # SBOM CycloneDX для пакетов
dotnet test --project tests/Tests.Package -c Release            # установка из artifacts
```

## Правила

- Идентификаторы английские, документация, комментарии, сообщения исключений и коммиты русские.
- Предупреждения — ошибки. Перед коммитом выполните `dotnet format Levante.Keyshift.slnx`.
- Версии зависимостей задаются только в `Directory.Packages.props`. Версию самих пакетов вычисляет MinVer по
  тегу, в файлах её нет. Выпуск — [docs/development/release.md](docs/development/release.md).
- Изменение публичного API отражается в `PublicAPI.Unshipped.txt`.
- Изменение Wire v1 или AAD запрещено: нужна новая версия формата и ADR.
- Новый провайдер обязан проходить `KeyWrappingProviderContract` из `Levante.Keyshift.Testing`.
- Тесты: xUnit v3, имена `Should_X_When_Y`, отдельный проект на каждый пакет и вид тестов.
- Ключи и токены в тестах создаются на время прогона. Исключение — публичные ключи `tests/vectors`.

## Ветки и PR

- Задача — GitHub issue. Ветка от `main`: `feature/<номер issue>-<коротко>`, например `feature/4-release`.
- В `main` изменения попадают только через PR. Нужны все шесть проверок CI, ветка должна быть актуальной относительно
  `main`, обсуждения в PR — закрыты. Прямой push, force-push и удаление `main` запрещены всем, включая администратора.
- Слияние только rebase: коммиты PR встают в `main` как есть, история линейная. Поэтому каждый коммит — законченный
  шаг с заголовком `тип: что сделано` (`feat`, `fix`, `test`, `docs`, `build`, `ci`), без тела. Ветка после слияния
  удаляется.
- PR связывается с задачей строкой `Closes #N` в описании.
- Теги `v*` создаёт только администратор, перемещать и удалять их нельзя. Публикация в nuget.org требует его
  подтверждения в environment `nuget` ([docs/development/release.md](docs/development/release.md)).

## Журнал изменений

[`CHANGELOG.md`](CHANGELOG.md) ведётся по релизам.

- Автор PR добавляет пункт в раздел «Не выпущено» в том же PR. При выпуске раздел закрывается версией и датой:
  `## [0.1.0-preview.1] - 2026-12-31`.
- Пункт описывает результат для пользователя пакета или эксплуатации, а не список файлов:
  `**Область:** что изменилось (#номер issue)`.
- Подразделы: Добавлено, Изменено, Исправлено, Производительность, Безопасность, Документация, Сборка,
  CI и инфраструктура, Тесты. Пустые не выводятся.
- Ломающее изменение публичного API, формата, метрик или поведения помечается **«Ломающее:»** в начале пункта и
  описывает, что сделать потребителю.
- Справочные документы описывают только текущее состояние. «Раньше…, теперь…» и номера задач пишутся здесь.
