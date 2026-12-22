# История изменений

Все значимые изменения пакетов `Levante.Keyshift*` фиксируются в этом файле.

Формат основан на [Keep a Changelog](https://keepachangelog.com/ru/1.1.0/), проект придерживается
[семантического версионирования](https://semver.org/lang/ru/). Версии пакетов, формата (`format_version`) и ключей
KMS независимы. Правила ведения журнала — в [CONTRIBUTING.md](CONTRIBUTING.md#журнал-изменений).

## [Не выпущено]

### Добавлено

- **Формат:** Wire v1 с префиксом `4B 53 01 00`, строгим разбором и key commitment.
- **Шифрование:** `IEnvelopeEncryptor` и `IEnvelopeMigrator`, политики по `purpose`, атомарная смена политики.
- **Vault:** адаптер Transit для HashiCorp Vault и OpenBao.
- **Testing:** preview-пакет с тестовыми KMS и контрактными тестами адаптера.

### Изменено

- **Примеры:** стенд Aspire поднимает Vault и OpenBao с TLS от временного CA и Vault Agent рядом с каждым сервером.
  Демо подключается по `https` с `CaCertificateFile`, без `AllowInsecureHttp` (#1).

### Документация

- **Участие:** кодекс поведения, шаблоны issue и PR, CODEOWNERS. Вопросы направляются в Discussions,
  уязвимости — в приватные сообщения (#14).
- **Vault:** пример Vault Agent с AppRole, разделы о TLS и namespaces (#1).

### Тесты

- **Интеграция:** все проверки на настоящих Vault и OpenBao идут по TLS. Проверены отказ без CA, с чужим CA, с
  просроченным сертификатом, с сертификатом на другое имя и при `https` на HTTP-порт (#1).
- **Интеграция:** SDK работает с токеном настоящего Vault Agent и продолжает читать после замены истёкшего токена (#1).
- **Утечки:** `LeakTests` больше не падает изредка с «Collection was modified»: проверки идут по снимку событий (#1).
- **Интеграция:** `X-Vault-Namespace` на OpenBao: ключ в namespace, отказ без namespace, вложенный namespace (#1).
