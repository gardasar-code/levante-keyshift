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
   - после первого стабильного выпуска в `src/Directory.Build.props` задана `PackageValidationBaselineVersion` —
     последняя опубликованная стабильная версия.
2. После слияния владелец ставит тег на коммит `main` и отправляет его:

   ```bash
   git tag v0.1.0-preview.1 origin/main
   git push origin v0.1.0-preview.1
   ```

3. Workflow [`Release`](../../.github/workflows/release.yml) проверяет и собирает пакеты, затем ждёт подтверждения в
   environment `nuget`. Владелец подтверждает публикацию на странице прогона.
4. После публикации создаётся GitHub Release: текст из раздела английского CHANGELOG, вложения — пакеты, символы и SBOM.
   Версия с суффиксом помечается как pre-release.
5. Когда nuget.org проиндексирует пакеты, `KeyshiftVersion` в `samples/Samples.PackageDemo` меняется на новую версию отдельным
   PR: CI установит пакеты и запустит пример.

Ручной запуск workflow (`Run workflow`) — пробный выпуск: те же проверки и сборка без аттестации, публикации и
GitHub Release.

## Что проверяет workflow

| Шаг | Отказ, если |
|---|---|
| `build/release-check.sh` | Тег не `vX.Y.Z[-prerelease]`; коммит не из истории `main`; в `CHANGELOG.md` или `CHANGELOG.ru.md` нет раздела версии; у стабильной версии непустой `PublicAPI.Unshipped.txt` |
| Сборка, формат, быстрые тесты | Предупреждение, ошибка формата или упавший тест |
| Интеграция | Упал тест на Vault или OpenBao |
| `dotnet pack` | Имя пакета не совпадает с тегом; package validation нашла несовместимость |
| Тесты пакетов | Пакеты не ставятся в чистый проект из локального feed |

## Происхождение и состав

- **SBOM.** `build/sbom.sh` создаёт CycloneDX JSON для каждого пакета. Инструмент закреплён в
  [`dotnet-tools.json`](../../dotnet-tools.json). SBOM есть и в артефактах каждого прогона CI.
- **Аттестация.** `actions/attest-build-provenance` подписывает происхождение `.nupkg` и `.snupkg` через Sigstore.
  Проверка: `gh attestation verify Levante.Keyshift.0.1.0.nupkg --repo gardasar-code/levante-keyshift`.
- **Подпись.** nuget.org ставит repository signature на каждый пакет. Авторской подписи нет.

## Публикация без ключей

nuget.org принимает пакеты по Trusted Publishing: `NuGet/login` меняет OIDC-токен прогона на ключ, который живёт
около часа. Долгоживущих API-ключей в секретах нет.

В GitHub уже настроено: environment `nuget` с обязательным подтверждением владельца и деплоем только с тегов `v*`,
переменная `NUGET_USER` с именем профиля nuget.org, правила для `main` и тегов `v*` (см. [CONTRIBUTING.md](../../CONTRIBUTING.ru.md#ветки-и-pr)).

Осталось настроить владельцу:

1. На nuget.org: **Trusted Publishing → Add policy**, владелец репозитория `gardasar-code`, репозиторий
   `levante-keyshift`, workflow `release.yml`, environment `nuget`.
2. На nuget.org: резерв префикса `Levante.Keyshift` (ID prefix reservation), чтобы чужие пакеты не могли выглядеть
   нашими.
