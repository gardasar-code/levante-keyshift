[Русский](https://github.com/gardasar-code/levante-keyshift/blob/main/README.ru.md) | **English**

# Levante.Keyshift

[![NuGet](https://img.shields.io/nuget/vpre/Levante.Keyshift?label=NuGet)](https://www.nuget.org/packages/Levante.Keyshift)
[![CI](https://img.shields.io/github/actions/workflow/status/gardasar-code/levante-keyshift/ci.yml?branch=main&label=CI)](https://github.com/gardasar-code/levante-keyshift/actions/workflows/ci.yml?query=branch%3Amain)
[![OpenSSF Scorecard](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.scorecard.dev%2Fprojects%2Fgithub.com%2Fgardasar-code%2Flevante-keyshift%3Fsource%3Dbadge&query=%24.score&label=OpenSSF%20Scorecard)](https://scorecard.dev/viewer/?uri=github.com/gardasar-code/levante-keyshift%3Fsource%3Dbadge)
[![OpenSSF Best Practices](https://img.shields.io/cii/level/18684?label=OpenSSF%20Best%20Practices)](https://www.bestpractices.dev/projects/18684)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](https://github.com/gardasar-code/levante-keyshift/blob/main/LICENSE)

Envelope encryption SDK for .NET 10 and .NET 11 with key rotation and crypto agility: the KMS and the key change through
configuration, not by rewriting business code. The first adapter is Transit in HashiCorp Vault and OpenBao.

> **No independent audit has been done.** Do not protect production data with it without your own review.

Website and documentation: [dargan.org/levante-keyshift](https://dargan.org/levante-keyshift/).

## What it gives you

- Each record is encrypted with its own 256-bit key, and that key is stored in the record wrapped by the KMS.
- A policy picks the route to the key by data purpose. The application knows neither the KMS nor the key name.
- Switching the KMS or rotating a key replaces only the wrapper: the data itself is not re-encrypted.
- Each record carries a format version and an algorithm number. The default is AES-256-GCM. ChaCha20-Poly1305 can be used for a
  [second layer with another cipher](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/two-ciphers.md).
- Data is bound to the tenant, the purpose and the object. A record cannot be read in someone else's context.
- Up to 128 records with one key are read or moved to another KMS [in one batch](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/overview.md#many-records-at-once),
  with one KMS request per step instead of one per record. From 0.2.0 they can be encrypted in a batch too.
- Experimental, from 0.2.0: [search by an exact value](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/search.md) and uniqueness of an encrypted field, through an index whose key
  stays in the KMS. The index shows which records are equal, so it does not suit every field.
- A write with an unresolved route is rejected before any network call.

## What it covers

| | Records in your storage | The connection to the KMS | Data for a partner |
|---|---|---|---|
| **What to install** | `Levante.Keyshift` and `Levante.Keyshift.Vault` | Also `Levante.Keyshift.Vault.StrictTls` | No package: [a guide](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/exchange.md) and a sample with the original `age` |
| **What you get** | Each record has its own key and opens only in its own context. The KMS and the key change without re-encrypting the data | In the mode `RequireX25519MLKEM768`: TLS 1.3 with this hybrid group, or no connection | A file for a hybrid key of the partner, ML-KEM-768 with X25519. An incomplete export does not get its final name |
| **Where it ends** | In the memory of the application, and for whoever has access to the key in the KMS | Only Vault and OpenBao, and only as far as a proxy that ends TLS. Your database, other services and incoming connections keep their own TLS | At the partner: no expiry, no revocation. `age` does not confirm the sender |
| **Status** | Stable since 0.1.0 | Experimental | A guide and a sample, not a part of the packages |

There are no post-quantum signatures. What a quantum computer changes for each layer: [post-quantum status](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/security.md#post-quantum-status).

## Quick start

```bash
dotnet add package Levante.Keyshift
dotnet add package Levante.Keyshift.Vault
```

```csharp
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Vault"));
```

In `appsettings.json`. Vault needs a Transit key and a file with a token first: [step by step with a local Vault](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/getting-started.md), [for production](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/vault.md).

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
using System.Text;
using Levante.Keyshift;

public sealed class EmailProtector(IEnvelopeEncryptor encryptor)
{
    public Task<byte[]> EncryptAsync(Guid tenantId, string profileId, string email, CancellationToken ct) =>
        encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, profileId), ct);

    public async Task<string> DecryptAsync(Guid tenantId, string profileId, byte[] envelope, CancellationToken ct)
    {
        using var email = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, profileId), ct);
        return Encoding.UTF8.GetString(email.Span);
    }

    private static EncryptionContext CreateContext(Guid tenantId, string profileId) =>
        EncryptionContext.Create(tenantId, "profile.email", profileId);
}
```

From 0.2.0 `EncryptStringAsync` and `DecryptStringAsync` do the conversion: they clear their temporary copy and reject a damaged string.

Register the class in DI and store the envelope instead of the email. Take the context from a trusted source, not from the request: the SDK does not perform authorization.

## See it running

You need the .NET 11 SDK, the .NET 10 runtime, Docker and the [Aspire CLI](https://aspire.dev/get-started/install-cli/). The command starts Vault and OpenBao
with TLS from a temporary CA, Vault Agent, and a demo that writes data through Vault, switches the route to OpenBao and
migrates the record:

```bash
dotnet run --project samples/Samples.AppHost
```

The same command starts a [web application with PostgreSQL](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.WebDemo/README.md) on http://localhost:5280: an encrypted column, a background
migration and a health check of the KMS.

Without Docker and Aspire: a demo on the packages from nuget.org with in-memory KMSs instead of real ones.

```bash
dotnet run --project samples/Samples.PackageDemo
```

To try a published version with real servers before an update: [an application with Vault, OpenBao and PostgreSQL](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.PackageTrial/README.md).
It rotates a key, revokes a token, freezes Vault and moves the records to OpenBao under load.

Writing an adapter for another KMS: [a sample with tests and steps](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.CustomAdapter/README.md).

Giving a part of the data to a partner who has no access to your KMS: [a guide](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/exchange.md) and
[a sample](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.PartnerExport/README.md) that encrypts an export with `age` and a hybrid key.

Storing files larger than 16 MiB: [a guide](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/large-objects.md) and
[a sample](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.LargeObjects/README.md) that cuts them into ordinary records with a manifest.

## Platforms

The packages target `net10.0` (LTS) and `net11.0`. `Microsoft.Extensions.*` dependencies follow the platform: 10.0.x
for .NET 10, 11.0.x for .NET 11. In .NET 11 some of them (`Options`, `DependencyInjection.Abstractions`,
`Logging.Abstractions`) are part of the platform itself, so the packages do not pull them for `net11.0`.

Native AOT is supported, except in `Levante.Keyshift.Vault.StrictTls` and `Levante.Keyshift.EntityFrameworkCore`: [what is checked](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/development/acceptance.md#native-aot).

## Packages

| Package | Purpose |
|---|---|
| `Levante.Keyshift` | Encryption, migration, policies |
| `Levante.Keyshift.Vault` | Transit adapter |
| `Levante.Keyshift.Vault.StrictTls` | Experimental. Refuses a connection to the KMS without the hybrid group `X25519MLKEM768` |
| `Levante.Keyshift.EntityFrameworkCore` | Experimental, from 0.2.0. Encrypts [properties of EF Core entities](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/ef-core.md) in batches |
| `Levante.Keyshift.Abstractions` | Contracts for your own adapters |
| `Levante.Keyshift.Testing` | In-memory KMS and adapter contract checks. Tests only |

## Documentation

- [Getting started](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/getting-started.md): the first encrypted record with a local Vault, step by step. [Testing your application](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/testing.md)
- [Comparison](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/comparison.md) with Vault Transit, Data Protection, AWS Encryption SDK, Asherah, F23 and Vellum
- [Architecture](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/overview.md) and [decisions](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/decisions/README.md)
- Before the first write: [choosing the context](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/context.md), [encrypting existing data](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/plaintext.md), [moving from another library](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/from-another-library.md), [Entity Framework Core](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/ef-core.md), [search on an encrypted field](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/search.md)
- [Configuration](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/configuration.md), [errors](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/errors.md), [telemetry](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/telemetry.md), [format](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/format.md), [compatibility](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/reference/compatibility.md)
- [Vault setup](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/vault.md), [Kubernetes with Vault Agent](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/kubernetes.md), [health check](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/health.md), [migration](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/migration.md), [KMS backup](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/kms-backup.md), [deleting the data of a tenant](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/tenant-deletion.md), [security and limits](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/operations/security.md), [threat model](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/architecture/threat-model.md)
- [Acceptance](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/development/acceptance.md), [performance](https://github.com/gardasar-code/levante-keyshift/blob/main/docs/development/performance.md), [contributing](https://github.com/gardasar-code/levante-keyshift/blob/main/CONTRIBUTING.md), [code of conduct](https://github.com/gardasar-code/levante-keyshift/blob/main/CODE_OF_CONDUCT.md)

Every document has a Russian version next to it (`*.ru.md`).

License: [Apache-2.0](https://github.com/gardasar-code/levante-keyshift/blob/main/LICENSE).
