[Русский](https://github.com/gardasar-code/levante-keyshift/blob/main/README.ru.md) | **English**

# Levante.Keyshift

Envelope encryption SDK for .NET 10 and .NET 11 in which the KMS and the key change through configuration, not by
rewriting business code. The first adapter is Transit in HashiCorp Vault and OpenBao.

> **Preview.** No independent audit has been done. Do not protect production data with it without your own review.

Website and documentation: [dargan.org/levante-keyshift](https://dargan.org/levante-keyshift/).

## What it gives you

- Each record is encrypted with its own AES-256-GCM key, and that key is stored in the record wrapped by the KMS.
- A policy picks the route to the key by data purpose. The application knows neither the KMS nor the key name.
- Switching the KMS or rotating a key replaces only the wrapper: the data itself is not re-encrypted.
- Each record carries a format version and an algorithm number, so another algorithm can be added later. V1 has only
  AES-256-GCM: a different one will need a new SDK version and re-encryption of the data.
- Data is bound to the tenant, the purpose and the object. A record cannot be read in someone else's context.
- A write with an unresolved route is rejected before any network call.

## Quick start

```bash
dotnet add package Levante.Keyshift --prerelease
dotnet add package Levante.Keyshift.Vault --prerelease
```

```csharp
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Vault"));
```

```json
{
  "Keyshift": {
    "Policies": [
      { "Purpose": "profile.email", "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" } }
    ]
  },
  "Vault": {
    "Address": "https://vault.example.invalid:8200",
    "TokenFile": "/vault/secrets/token",
    "Keys": [ { "KeyId": "profile-key", "TransitKeyName": "profile" } ]
  }
}
```

```csharp
var context = EncryptionContext.Create(tenantId, "profile.email", profileId);
byte[] envelope = await encryptor.EncryptAsync(data, context, ct);

using var plaintext = await encryptor.DecryptAsync(envelope, context, ct);
Use(plaintext.Span);
```

Take the context from a trusted source, not from the request: the SDK does not perform authorization.

## See it running

You need Docker and the [Aspire CLI](https://aspire.dev/get-started/install-cli/). The command starts Vault and OpenBao
with TLS from a temporary CA, Vault Agent, and a demo that writes data through Vault, switches the route to OpenBao and
migrates the record:

```bash
dotnet run --project samples/Samples.AppHost
```

Without Docker: a demo on the packages from nuget.org with in-memory KMSs instead of real ones.

```bash
dotnet run --project samples/Samples.PackageDemo
```

## Platforms

The packages target `net10.0` (LTS) and `net11.0`. `Microsoft.Extensions.*` dependencies follow the platform: 10.0.x
for .NET 10, 11.0.x for .NET 11. In .NET 11 some of them (`Options`, `DependencyInjection.Abstractions`,
`Logging.Abstractions`) are part of the platform itself, so the packages do not pull them for `net11.0`.

## Packages

| Package | Purpose |
|---|---|
| `Levante.Keyshift` | Encryption, migration, policies |
| `Levante.Keyshift.Vault` | Transit adapter |
| `Levante.Keyshift.Abstractions` | Contracts for your own adapters |
| `Levante.Keyshift.Testing` | In-memory KMS and adapter contract checks. Tests only |

## Documentation

- [Architecture](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/overview.md) and [decisions](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/decisions/README.md)
- [Configuration](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/configuration.md), [errors](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/errors.md), [telemetry](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/telemetry.md), [format](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/format.md)
- [Vault setup](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/vault.md), [migration](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/migration.md), [security and limits](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/security.md), [threat model](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/threat-model.md)
- [Acceptance](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/development/acceptance.md), [performance](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/development/performance.md), [contributing](https://github.com/gardasar-code/levante-keyshift/blob/main/CONTRIBUTING.md), [code of conduct](https://github.com/gardasar-code/levante-keyshift/blob/main/CODE_OF_CONDUCT.md)

Every document has a Russian version next to it (`*.ru.md`).

License: [Apache-2.0](https://github.com/gardasar-code/levante-keyshift/blob/main/LICENSE).
