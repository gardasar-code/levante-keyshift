[Русский](https://github.com/gardasar-code/levante-keyshift/blob/main/src/Keyshift.Vault.StrictTls/README.ru.md) | **English**

# Levante.Keyshift.Vault.StrictTls

**Experimental:** the API can change in any version.

Requires the hybrid post-quantum group `X25519MLKEM768` and TLS 1.3 for one Transit provider of `Levante.Keyshift.Vault`. If the
server does not have the group, the connection is refused before the token is sent. There is no fallback.

```csharp
#pragma warning disable LKS9001 // The API is experimental.
services.AddKeyshiftVaultTransit("vault-a", options => { /* as usual */ }, VaultTlsMode.RequireX25519MLKEM768);
```

Install it in the same version as `Levante.Keyshift.Vault`: the package works only with that version.

TLS is done by [BouncyCastle.Cryptography](https://www.nuget.org/packages/BouncyCastle.Cryptography) (MIT). .NET checks the
server certificate and signs with the client key. The limits and the verified platforms:
[Vault and OpenBao](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/vault.md#requiring-the-group-for-one-provider).

Licence: Apache-2.0.
