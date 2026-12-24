**Русский** | [English](README.md)

# Levante.Keyshift.Vault.StrictTls

**Экспериментальный пакет:** API может измениться в любой версии.

Требует гибридную постквантовую группу `X25519MLKEM768` и TLS 1.3 для одного провайдера Transit из `Levante.Keyshift.Vault`. Если
у сервера этой группы нет, соединение отклоняется до отправки токена. Отката нет.

```csharp
#pragma warning disable LKS9001 // API экспериментальный.
services.AddKeyshiftVaultTransit("vault-a", options => { /* как обычно */ }, VaultTlsMode.RequireX25519MLKEM768);
```

Ставьте его той же версии, что и `Levante.Keyshift.Vault`: пакет работает только с ней.

TLS выполняет [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) (MIT). Сертификат сервера
проверяет .NET, он же подписывает ключом клиента. Ограничения и проверенные платформы:
[Vault и OpenBao](../../docs/operations/vault.ru.md#как-потребовать-группу-для-одного-провайдера).

Лицензия: Apache-2.0.
