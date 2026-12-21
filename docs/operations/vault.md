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

Серверный `rewrap` не принимает `associated_data`, поэтому для ключей с привязкой он невозможен
([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.md)).

## Токен

SDK не выполняет вход. Vault Agent пишет токен в файл, SDK читает его и подхватывает замену без перезапуска. Файл должен быть
доступен только пользователю приложения. Заменяйте его атомарно, через переименование.

У каждого зарегистрированного провайдера свои HTTP-соединения, токен и доверие TLS.
