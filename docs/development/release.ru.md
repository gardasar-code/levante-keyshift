**Русский** | [English](release.md)

# Выпуск

Пакеты публикуются в nuget.org из GitHub Actions по тегу. Вручную пакеты не публикуются.

## Версии

Версию вычисляет [MinVer](https://github.com/adamralph/minver) по git-тегам, в файлах она не хранится. Все пакеты
выпускаются одной версией.

| Состояние | Версия |
|---|---|
| Тег `v0.1.0-preview.1` на коммите | `0.1.0-preview.1` |
| Тег `v0.1.0` на коммите | `0.1.0` |
| Три коммита после `v0.1.0-preview.1` | `0.1.0-preview.1.3` |
| Пять коммитов после `v0.1.0` | `0.1.1-alpha.0.5` |
| Тегов ещё нет | `0.1.0-alpha.0.<высота>` |

Промежуточные сборки остаются артефактами прогона CI и в nuget.org не попадают. Версии формата (`format_version`)
и ключей KMS от версии пакетов не зависят.

## Порядок выпуска

1. PR выпуска в `main`:
   - раздел «Не выпущено» в [CHANGELOG.md](../../CHANGELOG.md) и [CHANGELOG.ru.md](../../CHANGELOG.ru.md) закрыт версией и датой: `## [0.1.0] - 2027-01-15`;
   - для стабильной версии API перенесён из `PublicAPI.Unshipped.txt` в `PublicAPI.Shipped.txt` всех пакетов;
   - `ghcr.io/gitleaks/gitleaks` в [`ci.yml`](../../.github/workflows/ci.yml) обновлён до последнего выпуска, тег вместе с
     digest: образ в команде `run` Dependabot не видит.

   Раздел стабильной версии пишется для тех, кто пропустил кандидатов в выпуск: он повторяет все их записи «Несовместимо» и главные
   изменения. В GitHub Release попадает только раздел своей версии.
2. После слияния владелец ставит тег на коммит `main` и отправляет его:

   ```bash
   git fetch origin &&
     git switch --detach origin/main &&
     git tag v0.1.0-preview.1 origin/main &&
     build/release-check.sh v0.1.0-preview.1 &&
     git push origin v0.1.0-preview.1
   ```

   Это одна команда: если проверка не прошла, тег не отправится. Отправленный тег нельзя
   ни передвинуть, ни удалить, поэтому ошибка стоит номера версии. Перед повторным запуском удалите локальный тег:
   `git tag -d v0.1.0-preview.1`.

3. Workflow [`Release`](../../.github/workflows/release.yml) проверяет и собирает пакеты и, если все проверки
   прошли, сразу публикует их. Подтверждения нет, а опубликованную версию нельзя заменить, поэтому до тега сделайте пробный
   выпуск на `main`.
4. После публикации создаётся GitHub Release: текст из раздела английского CHANGELOG, вложения — пакеты, символы, SBOM и
   файл происхождения. Версия с суффиксом помечается как pre-release.
5. Когда nuget.org проиндексирует пакеты, `KeyshiftVersion` в `samples/Samples.PackageDemo` и `samples/Samples.PackageTrial`
   меняется на новую версию отдельным PR вместе с lock-файлами (`dotnet restore <проект>`): CI установит пакеты и запустит оба примера,
   второй — с настоящими серверами. Тот же PR
   задаёт эту версию в `PackageValidationBaselineVersion` в `src/Directory.Build.props` и удаляет файлы
   `CompatibilitySuppressions.xml`. После первой стабильной версии он ещё убирает `--prerelease` с обеих посадочных страниц: сайт
   публикуется сразу после слияния, и раньше эти команды ещё не работали бы.

Ручной запуск workflow (`Run workflow`) — пробный выпуск: те же проверки и сборка без аттестации, публикации и
GitHub Release, в том числе на теге. Если выпуск по тегу упал по внешней причине, перезапустите упавшие jobs того же прогона:
`gh run rerun <id прогона> --failed`.

## Совместимость

`dotnet pack` сравнивает каждый пакет с версией на nuget.org из `PackageValidationBaselineVersion` и отказывает, если публичный
API изменился несовместимо. Если изменение намеренное, выполните
`dotnet pack src/<проект> -c Release -p:ApiCompatGenerateSuppressionFile=true`, закоммитьте созданный
`CompatibilitySuppressions.xml` и начните запись в CHANGELOG со слова «Несовместимо».

`Levante.Keyshift` и `Levante.Keyshift.Testing` зависят от точной версии `Levante.Keyshift.Abstractions`, а
`Levante.Keyshift.Vault.StrictTls` — от точной версии `Levante.Keyshift.Vault`: они используют внутренние члены, а их эта проверка
не видит. Ссылка на проект, внутренние члены которого используются, помечена `ExactVersion="true"`.

## Что проверяет workflow

| Шаг | Отказ, если |
|---|---|
| `build/release-check.sh` | Тег не `vX.Y.Z[-prerelease]`; коммит не из истории `main`; рабочая копия не совпадает с тегом; в `CHANGELOG.md` или `CHANGELOG.ru.md` нет раздела версии или он пустой; у стабильной версии непустой `PublicAPI.Unshipped.txt` или в README остался `--prerelease` |
| Сборка, формат, быстрые тесты | Предупреждение, ошибка формата или упавший тест |
| Интеграция | Упал тест на Vault или OpenBao |
| `dotnet pack` | Имя пакета не совпадает с тегом; package validation нашла несовместимость |
| Тесты пакетов | Пакеты не ставятся в чистый проект из локального feed |

## Происхождение и состав

- **SBOM.** `build/sbom.sh` создаёт CycloneDX JSON для каждого пакета. Инструмент закреплён в
  [`dotnet-tools.json`](../../dotnet-tools.json). SBOM есть и в артефактах каждого прогона CI.
- **Аттестация.** `actions/attest-build-provenance` подписывает происхождение `.nupkg` и `.snupkg` через Sigstore.
  Проверка: `gh attestation verify Levante.Keyshift.0.1.0.nupkg --repo gardasar-code/levante-keyshift`.
  Те же данные приложены к GitHub Release одним файлом на все пакеты: `Levante.Keyshift.<version>.intoto.jsonl`.
  Чтобы проверить пакет по скачанному файлу, добавьте `--bundle Levante.Keyshift.0.1.0.intoto.jsonl`.
- **Подпись.** nuget.org ставит repository signature на каждый пакет. Авторской подписи нет.

## Bouncy Castle

От `BouncyCastle.Cryptography` зависит только экспериментальный `Levante.Keyshift.Vault.StrictTls`: лицензия MIT, своих зависимостей нет.

Как обновить библиотеку:

1. Когда публикуется уязвимость, NuGetAudit останавливает сборку, а на каждую новую версию Dependabot открывает отдельный PR.
   Исправление TLS, X.509, ML-KEM или X25519 вливается первым, и сразу нужен свой выпуск.
2. Прочитайте [описание версии](https://www.bouncycastle.org/download/bouncy-castle-c/#release-notes), прежде всего про TLS.
   Берите только стабильные версии.
3. Измените версию в `Directory.Packages.props` и выполните `dotnet restore`: изменятся и lock-файлы.
4. Запустите тесты пакета и `tests/Tests.Unit.Vault/tls-groups.sh`. Они проверяют, что предлагает клиент, отказы и соединение с
   OpenSSL.

## EF Core

`Levante.Keyshift.EntityFrameworkCore` следует за версией EF Core для каждой платформы, как `Microsoft.Extensions.*`. `Npgsql` в
`Directory.Packages.props` должен подходить своему провайдеру для EF Core, `dotnet-ef` в `dotnet-tools.json` — самой новой версии EF Core. После первого
выпуска пакета удалите из его проекта пустой `PackageValidationBaselineVersion`.

## Публикация без ключей

nuget.org принимает пакеты по Trusted Publishing: `NuGet/login` меняет OIDC-токен прогона на ключ, который живёт
около часа. Долгоживущих API-ключей в секретах нет.

В GitHub уже настроено: environment `nuget` с деплоем только с тегов `v*` и без обязательного подтверждения,
переменная `NUGET_USER` с именем профиля nuget.org, правила для `main` и тегов `v*` (см. [CONTRIBUTING.md](../../CONTRIBUTING.ru.md#ветки-и-pr)).

На nuget.org уже настроено: политика Trusted Publishing с владельцем репозитория `gardasar-code`, репозиторием `levante-keyshift`, workflow
`release.yml` и environment `nuget`.

Заявка отправлена в nuget.org, но ещё не одобрена: резерв префикса `Levante.Keyshift` (ID prefix reservation), чтобы чужие пакеты не могли выглядеть
нашими.
