**Русский** | [English](vault.md)

# Настройка Vault и OpenBao

Проверено на HashiCorp Vault 2.2.2 и OpenBao 2.7.4.

## Ключ

```bash
vault secrets enable transit
vault write transit/keys/profile type=aes256-gcm96 exportable=false allow_plaintext_backup=false
```

## Права

Приложению нужны только две операции над своим ключом:

```hcl
path "transit/encrypt/profile" { capabilities = ["update"] }
path "transit/decrypt/profile" { capabilities = ["update"] }
```

`create` не выдавайте: с ним `encrypt` молча создаст ключ при опечатке в имени.

Задача миграции работает под отдельной ролью с `EnableRewrap = true`. Права зависят от `ContextBinding`:

| Привязка | Права роли миграции | Как обновляется обёртка |
|---|---|---|
| `true` | `encrypt` и `decrypt` | Ключ данных ненадолго раскрывается в памяти задачи |
| `false` | `rewrap` | На сервере, ключ данных его не покидает |

Это права для ротации того же ключа. Если у одного провайдера есть ключи и с привязкой, и без неё, роли нужен `decrypt` и на
ключи без привязки. Для переноса на другой ключ выдайте `decrypt` на старый ключ, `encrypt` и `decrypt` на новый: SDK
проверяет новую обёртку до возврата результата.

Серверный `rewrap` не принимает `associated_data`, поэтому для ключей с привязкой он невозможен
([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.ru.md)).

## Токен

SDK не выполняет вход. Vault Agent пишет токен в файл, SDK читает его и подхватывает замену без перезапуска. Файл должен быть
доступен только пользователю приложения. Заменяйте его атомарно, через переименование: file sink Agent делает именно так.

Пример Agent с AppRole. Так же настроен стенд Aspire, на нём проверены HashiCorp Vault и OpenBao:

```hcl
vault {
  address = "https://vault.example.invalid:8200"
  ca_cert = "/etc/vault-agent/ca.crt"
}

auto_auth {
  method "approle" {
    config = {
      role_id_file_path   = "/etc/vault-agent/role-id"
      secret_id_file_path = "/etc/vault-agent/secret-id"
    }
  }

  sink "file" {
    config = {
      path = "/vault/secrets/token"
      mode = 0640
    }
  }
}
```

Когда срок токена истекает, Agent входит заново и записывает новый токен. SDK проверяет файл раз в
`TokenRefreshInterval`, а после ответа 403 перечитывает его сразу, поэтому операция, попавшая на смену токена, не
теряется.

## TLS

Адрес задаётся только с `https`. Собственный CA указывается в `CaCertificateFile`: тогда доверие строится только
на нём, системное хранилище не используется. Соединение отклоняется до отправки токена, если сертификат выдан другим
CA, просрочен или выдан на другое имя.

Промежуточные сертификаты должен присылать сервер, либо они должны быть в доверенном хранилище: SDK их не скачивает. Иначе
тот, кто перехватил соединение, мог бы заставить хост приложения отправить запрос на адрес из своего сертификата.

Отзыв проверяется по умолчанию, с `CaCertificateFile` и без него. Соединение отклоняется с `ProviderUnavailable`, и когда
сертификат отозван, и когда статус узнать нельзя: CA не публикует ни CRL, ни OCSP либо они недоступны с хоста приложения.
Для CRL и OCSP обычно нужен исходящий HTTP. Если ваш CA их не публикует, выключите проверку явно:

```json
{ "CertificateRevocationMode": "NoCheck" }
```

Отозванный сертификат тогда принимается до конца срока, поэтому выпускайте короткоживущие. На macOS .NET проверяет отзыв
только через OCSP: сертификат, у которого есть только CRL, там отклоняется.

## Namespaces

`Namespace` передаётся в заголовке `X-Vault-Namespace`. Вложенный namespace указывается полным путём, например
`team-a/payments`; завершающий `/` допустим. Ключ и токен должны принадлежать этому namespace: без заголовка ключ из
namespace недоступен (`KeyUnavailable`). Проверено на OpenBao. В HashiCorp Vault namespaces есть только в Enterprise,
там SDK не проверялся.

У каждого зарегистрированного провайдера свои HTTP-соединения, токен и доверие TLS.
