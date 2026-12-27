**Русский** | [English](CONTRIBUTING.md)

# Участие в разработке

Нужны .NET SDK 11 и runtime .NET 10 (тесты идут на обоих TFM), а для интеграционных тестов Docker и [Aspire CLI](https://aspire.dev/get-started/install-cli/).

```bash
dotnet restore Levante.Keyshift.slnx
dotnet build Levante.Keyshift.slnx -c Release
dotnet test --solution Levante.Keyshift.Tests.slnf -c Release   # быстрые, без Docker
dotnet test --project tests/Tests.Aspire -c Release             # Vault и OpenBao в контейнерах
dotnet tool restore
dotnet test --project tests/Tests.EntityFrameworkCore -c Release  # EF Core 10 и 11 с PostgreSQL в контейнере
tests/Tests.Unit.Vault/tls-groups.sh                            # группа обмена ключами TLS и строгий TLS, в контейнерах
tests/Tests.Aot/native-aot.sh                                   # Native AOT с Vault и OpenBao; нужны OpenSSL 3 и clang или инструменты Xcode
dotnet pack Levante.Keyshift.slnx -c Release -o artifacts
build/sbom.sh artifacts                                         # SBOM CycloneDX для пакетов
dotnet test --project tests/Tests.Package -c Release            # установка из artifacts
```

## Правила

- Идентификаторы английские. Документация на английском, русская копия лежит рядом в файле `*.ru.md`, и правка
  вносится в оба файла. Комментарии в коде, XML-доки, сообщения исключений и логов, CI и коммиты —
  на английском.
- Предупреждения — ошибки. Перед коммитом выполните `dotnet format Levante.Keyshift.slnx`.
- Версии зависимостей задаются только в `Directory.Packages.props`. Версию самих пакетов вычисляет MinVer по
  тегу, в файлах её нет. Выпуск — [docs/development/release.ru.md](docs/development/release.ru.md).
- После изменения зависимостей выполните `dotnet restore Levante.Keyshift.slnx` и закоммитьте изменённые файлы
  `packages.lock.json`: CI восстанавливает пакеты в режиме locked и падает, если файлы не совпадают с проектами.
- Изменение публичного API отражается в `PublicAPI.Unshipped.txt`.
- Изменение Wire v1 или AAD запрещено: нужна новая версия формата и ADR.
- Новый провайдер обязан проходить `KeyWrappingProviderContract` из `Levante.Keyshift.Testing`.
- Пакеты и их тесты собираются под `net10.0` и `net11.0`. Один TFM (`net10.0`) только у примеров с их тестами,
  стенда Aspire и тестов пакетов: последние сами проверяют установку на обоих TFM. Код без `#if` по платформе: API
  обоих TFM одинаков и описан одними `PublicAPI.*.txt`.
- Тесты: xUnit v3, имена `Should_X_When_Y`, отдельный проект на каждый пакет и вид тестов.
- Ключи и токены в тестах создаются на время прогона. Исключение — публичные ключи `tests/vectors`.

## Сайт

[dargan.org/levante-keyshift](https://dargan.org/levante-keyshift/ru/) собирается из `site/` (лендинг, меню, оформление), `docs/`
и XML-доков пакетов. Публикуется при слиянии в `main`.

```bash
build/site.sh                                    # нужен Python 3, результат в site/_site
python3 -m http.server --directory site/_site    # http://localhost:8000
```

- Новый документ добавляется в меню на обоих языках: `site/docs/toc.yml` и `site/ru/docs/toc.yml`.
- Страницы `site/index.html` и `site/ru/index.html` повторяют быстрый старт и ограничения. Если они меняются в README или
  `docs/`, правятся и обе страницы.
- Тексты этих страниц, которые меняются от нажатий, лежат в `site/assets/landing.en.js` и `site/assets/landing.ru.js`, сцены в
  `site/assets/scenes.js`. Цвета и размеры: токены в начале `site/assets/landing.css`. Тема документации в `site/template/public`
  повторяет цвета.
- Битая ссылка или якорь останавливают сборку.

## Ветки и PR

- Задача — GitHub issue. Ветка от `main`: `feature/<номер issue>-<коротко>`, например `feature/4-release`.
- Проверки по изменённым файлам выбирает `build/check-scope.sh`. Для сайта, журнала изменений и шаблонов issue и PR проверки кода
  пропускаются. Документация, примеры и workflow, кроме `ci.yml`, проверяются только на Ubuntu. Всё остальное, включая код
  `Samples.CustomAdapter`, тестируется ещё на Windows и macOS.
- У GitHub часто нет свободной машины macOS, и обязательная проверка `Fast tests (macos-latest)` отменяется примерно через 15 минут
  в очереди. Workflow `Rerun macOS tests` запускает её снова, до трёх раз. После этого запустите её вручную:
  `gh run rerun <id прогона> --failed`.
- В `main` изменения попадают только через PR. Нужны все обязательные проверки CI, включая CodeQL, ветка должна быть актуальной относительно
  `main`, обсуждения в PR — закрыты. Прямой push, force-push и удаление `main` запрещены всем, включая администратора.
- Слияние только rebase: коммиты PR встают в `main` как есть, история линейная. Поэтому каждый коммит — законченный
  шаг с заголовком `тип: что сделано` (`feat`, `fix`, `test`, `docs`, `build`, `ci`), без тела. Ветка после слияния
  удаляется.
- PR связывается с задачей строкой `Closes #N` в описании.
- Теги `v*` создаёт только администратор, перемещать и удалять их нельзя. После тега пакеты публикуются
  в nuget.org, как только пройдут проверки, без отдельного подтверждения ([docs/development/release.ru.md](docs/development/release.ru.md)).

## Журнал изменений

[`CHANGELOG.md`](CHANGELOG.md) на английском и [`CHANGELOG.ru.md`](CHANGELOG.ru.md) ведутся по релизам. Каждый
пункт пишется в оба файла.

- Автор PR добавляет пункт в раздел «Не выпущено» в том же PR. При выпуске раздел закрывается версией и датой:
  `## [0.1.0-preview.1] - 2026-12-31`, в обоих файлах. Текст GitHub Release берётся из английского.
- Пункт описывает результат для пользователя пакета или эксплуатации, а не список файлов:
  `**Область:** что изменилось (#номер issue)`.
- Подразделы: Добавлено, Изменено, Исправлено, Производительность, Безопасность, Документация, Сборка,
  CI и инфраструктура, Тесты. В английском файле: Added, Changed, Fixed, Performance, Security, Documentation,
  Build, CI and infrastructure, Tests. Пустые не выводятся.
- Ломающее изменение публичного API, формата, метрик или поведения помечается **«Несовместимо»** (в английском файле **Breaking:**) в начале пункта и
  описывает, что сделать потребителю.
- Справочные документы описывают только текущее состояние. «Раньше…, теперь…» и номера задач пишутся здесь.
