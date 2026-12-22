**Русский** | [English](CHANGELOG.md)

# История изменений

Все значимые изменения пакетов `Levante.Keyshift*` фиксируются в этом файле.

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), проект придерживается
[семантического версионирования](https://semver.org/lang/ru/). Версии пакетов, формата (`format_version`) и ключей
KMS независимы. Правила ведения журнала — в [CONTRIBUTING.ru.md](CONTRIBUTING.ru.md#журнал-изменений).

## [Не выпущено]

### Добавлено

- **Платформы:** пакеты собраны под `net10.0` и `net11.0`. Для `net11.0` зависимости `Microsoft.Extensions.*` из
  линейки 11.0.x, а `Options`, `DependencyInjection.Abstractions` и `Logging.Abstractions` не подключаются: в .NET 11
  они входят в платформу (#11).
- **Формат:** Wire v1 с префиксом `4B 53 01 00`, строгим разбором и key commitment.
- **Шифрование:** `IEnvelopeEncryptor` и `IEnvelopeMigrator`, политики по `purpose`, атомарная смена политики.
- **Vault:** адаптер Transit для HashiCorp Vault и OpenBao.
- **Testing:** preview-пакет с тестовыми KMS и контрактными тестами адаптера.

### Изменено

- **Сообщения:** сообщения исключений и логов, описания метрик и XML-доки на английском. Коды `LKS####` и имена метрик
  не изменились (#22).
- **Примеры:** стенд Aspire поднимает Vault и OpenBao с TLS от временного CA и Vault Agent рядом с каждым сервером.
  Демо подключается по `https` с `CaCertificateFile`, без `AllowInsecureHttp` (#1).

### Исправлено

- **Vault:** ответ Transit с неверным UTF-8 или одиночным суррогатом даёт обычный `KeyProviderException` с кодом
  `ProviderRejected`. Раньше адаптер выпускал `InvalidOperationException`, а часть ключа данных могла остаться в стеке
  неочищенной. Найдено фаззингом (#6).

### Документация

- **Языки:** документация на английском, русская копия рядом в файлах `*.ru.md`. Журнал изменений ведётся на обоих
  языках, текст GitHub Release — на английском (#20).
- **Выпуск:** порядок выпуска, проверки workflow и разовая настройка nuget.org и GitHub —
  [docs/development/release.ru.md](docs/development/release.ru.md) (#4).
- **Участие:** кодекс поведения, шаблоны issue и PR, CODEOWNERS. Вопросы направляются в Discussions,
  уязвимости — в приватные сообщения (#14).
- **Vault:** пример Vault Agent с AppRole, разделы о TLS и namespaces (#1).

### Сборка

- **Зависимости:** `Microsoft.SourceLink.GitHub` 11.0.101 и SDK 11.0.101 в `global.json`, как в lock-файлах (#27).
- **SDK:** сборка на .NET SDK 11. Быстрые тесты и тесты пакетов идут на обоих TFM (#11).
- **Версии:** версию пакетов вычисляет MinVer по тегу `vX.Y.Z[-prerelease]`. Между тегами собирается
  `X.Y.Z-alpha.0.<высота>` (#4).
- **Пакеты:** package validation на каждом `dotnet pack`. SBOM CycloneDX для каждого пакета (`build/sbom.sh`) (#4).

### CI и инфраструктура

- **Языки:** workflow, названия проверок CI и скрипты сборки на английском (#22).
- **Цепочка поставки:** actions закреплены по SHA, образ gitleaks — по digest, права выдаются только на уровне job.
  Dependabot еженедельно предлагает обновления NuGet и actions группами, CodeQL проверяет код пакетов на PR и раз в
  неделю (#3).
- **Выпуск:** workflow `release.yml` по тегу: гейты (тег на `main`, раздел CHANGELOG, пустой `PublicAPI.Unshipped`
  у стабильной версии), полный набор тестов, аттестация происхождения, публикация в nuget.org через Trusted Publishing
  после подтверждения владельцем, GitHub Release с текстом из CHANGELOG (#4).
- **Репозиторий:** `main` меняется только через PR со всеми проверками CI и слиянием rebase. Теги `v*` создаёт
  только администратор, перемещать и удалять их нельзя (#4).
- **CI:** SBOM в артефактах каждого прогона, полная история git для MinVer (#4).

### Тесты

- **Фаззинг:** цели AFL++ для конверта и ответов Transit, результат сравнивается с эталонными разборами protobuf и
  JSON — [tests/Tests.Fuzzing](tests/Tests.Fuzzing/README.ru.md) (#6).
- **Интеграция:** все проверки на настоящих Vault и OpenBao идут по TLS. Проверены отказ без CA, с чужим CA, с
  просроченным сертификатом, с сертификатом на другое имя и при `https` на HTTP-порт (#1).
- **Интеграция:** SDK работает с токеном настоящего Vault Agent и продолжает читать после замены истёкшего токена (#1).
- **Утечки:** `LeakTests` больше не падает изредка с «Collection was modified»: проверки идут по снимку событий (#1).
- **Интеграция:** `X-Vault-Namespace` на OpenBao: ключ в namespace, отказ без namespace, вложенный namespace (#1).
