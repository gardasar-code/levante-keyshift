[Русский](comparison.ru.md) | **English**

# Comparison with other ways to encrypt data

Envelope encryption for .NET: Keyshift next to Vault Transit, ASP.NET Core Data Protection, AWS Encryption SDK, GoDaddy Asherah,
F23.EnvelopeEncryption and Vellum. This page helps you choose, also when the choice is not Keyshift. The facts were checked on
27 December 2026 against the documentation and source code of the versions below. We read the code of the other projects but did not
run it.

- "Not checked" means that we have no confirmed fact, not that something is missing.
- We do not compare speed: we have no measurements of the others.
- Found a mistake or an outdated fact? [Open an issue](https://github.com/gardasar-code/levante-keyshift/issues/new/choose).

| Product | Version | Released |
|---|---|---|
| Levante.Keyshift | [0.1.0][nuget-keyshift] | 26 December 2026 |
| Transit in HashiCorp Vault and OpenBao, called directly | [Vault 2.2.3][vault-release], [OpenBao 2.7.4][bao-release] | 21 and 17 December 2026 |
| ASP.NET Core Data Protection | [11.0.1][d-nuget] | 8 December 2026 |
| AWS Encryption SDK for .NET | [5.0.0][w-nuget] | 25 March 2026 |
| GoDaddy Asherah, C# | [`GoDaddy.Asherah.AppEncryption` 0.12.0][a-nuget] | 6 December 2026 |
| GoDaddy Asherah, Rust core with a .NET binding | [`GoDaddy.Asherah.Encryption` 0.50.37][n-nuget] | 10 August 2026 |
| F23.EnvelopeEncryption | [0.4.1][f-nuget] | 4 April 2024 |
| Vellum by OkaySire | [0.4.2][v-nuget] | 28 September 2026 |

Google Tink is not in the tables: its [documentation][tink-languages] lists Java, C++, Python, Go and Objective-C, and there is no .NET
version among [its repositories][tink-repos].

## When Keyshift does not fit

- **Your keys are in AWS KMS, Azure Key Vault or Google Cloud KMS.** The only ready adapter is Transit in Vault and OpenBao. For
  another KMS you [write an adapter](../samples/Samples.CustomAdapter/README.md) yourself.
- **You need an independent audit.** [There has been none](operations/security.md), and production readiness is not claimed.
- **You encrypt large files or streams.** Only whole objects up to 16 MiB are supported. A larger file has to be
  [cut into parts](operations/large-objects.md) by your application, and a key rotation then rewrites all of it.
- **You must read while the KMS is down, or cannot afford a KMS call per record.** Data keys are not cached. A batch needs fewer calls,
  but still needs the KMS.
- **You need to search inside an encrypted field, by a range or by order.** Keyshift finds only exactly equal values, through an experimental
  [search index](operations/search.md). It is in `main` and **not released yet**, and it discloses which records are equal.
- **You want EF Core to encrypt by itself.** The [package for EF Core](operations/ef-core.md) is experimental, in `main` and **not released yet**, and
  your code calls the encryption explicitly.
- **Your application runs on .NET 9 or older.** The packages need .NET 10 or 11.
- **You need a project with a long history or a team behind it.** The first stable version came out on 26 December 2026, and there is
  [one maintainer](architecture/threat-model.md).

## Services and SDKs of large vendors

| | Keyshift | Transit directly | Data Protection | AWS Encryption SDK |
|---|---|---|---|---|
| **Where the data key lives** | Each record has its own key. It is stored in the record, wrapped by the KMS, and is open in the process for one operation | With `encrypt` there is none: [the data goes to the server][t-docs]. With [`datakey`][t-datakey] the application gets a key and handles it itself | Keys are derived from a master key of the [key ring][d-defaults]. The ring is in the storage you choose and in the memory of the process | Each message has its own key. It is stored in the message, [wrapped by one or more wrapping keys][w-keyrings] |
| **Context binding** | Required: tenant, purpose and object | Optional: [`associated_data`, or `context`][t-encrypt] for keys with derivation | [Purpose strings][d-purpose] are required and take part in key derivation | [Optional][w-concepts] name and value pairs, stored in the message in the clear. A [separate component][w-concepts] can make them required |
| **What is needed to read a record** | The record, its context, the key in the KMS and a route to it in the policy | The ciphertext, the same context if there was one, the key on the server | The data, the same purposes and [the key in the ring][d-keys] | The message and access to [any one][w-keyrings] of its wrapping keys |
| **Which KMSs work now** | Transit in Vault and OpenBao | Vault, OpenBao | None is required. The ring can be protected with [Azure Key Vault][d-config], [a certificate or Windows DPAPI][d-rest]. Others: not checked | [AWS KMS][w-keyrings], or AES and RSA wrapping keys of your own |
| **Changing the KMS** | Only the wrapping changes, the data is not encrypted again: [migration](operations/migration.md) | [`rewrap`][t-api] moves to a new version of the same key. The key itself moves through [`backup` and `restore`][t-api] if this is allowed for it | Between services: not checked. After a rotation in Azure Key Vault [the old versions must be kept][d-config] | The client [only encrypts and decrypts][w-client], so existing messages are encrypted again. New ones can be wrapped by [several keys at once][w-keyrings] |
| **Key cache** | None | None in your application, unless you keep keys from `datakey` | The ring is [in memory and refreshed][d-keys] about every 24 hours | [No data key cache][w-net]. The [hierarchical keyring][w-hierarchy] caches branch keys and keeps them in DynamoDB |
| **Batches** | Reading and migration: up to 128 records. Encryption: the same since 0.2.0, not in 0.1.0 | [Yes, `batch_input`][t-encrypt] | [No][d-api] | [No][w-client] |
| **Streams** | No, objects up to 16 MiB | No, a request is [up to 32 MB][t-docs] by default | [No][d-api] | [Not in the .NET version][w-net] |
| **.NET versions** | 10, 11 | Any: it is an HTTP API | [.NET 11, .NET Standard 2.0, .NET Framework 4.6.2][d-nuget] | [.NET 6 and later, .NET Framework 4.8][w-net] |
| **License** | Apache-2.0 | Vault: [BUSL-1.1][t-license]. OpenBao: [MPL-2.0][t-bao-license] | [MIT][d-nuget] | [Apache-2.0][w-nuget] |
| **External audit** | None | Vault 1.21.0: [a public report][t-audit] by the ALMOND laboratory, funded by the French agency ANSSI. OpenBao: not checked | Not checked | Not checked. AWS writes the library [in Dafny, with proofs][w-net] |

In OpenBao we checked [the same parameters][t-bao] of `encrypt`; for its other cells we relied on the Vault documentation.

## Envelope encryption libraries for .NET

Asherah has two packages. Where they differ, "C#" is `GoDaddy.Asherah.AppEncryption` and "Rust" is `GoDaddy.Asherah.Encryption`.

| | Keyshift | Asherah | F23.EnvelopeEncryption | Vellum |
|---|---|---|---|---|
| **Where the data key lives** | Each record has its own key, stored in it and wrapped by the KMS | Each record has its own key, wrapped by an intermediate key, and that by a system key. [Both are in a separate store][a-design], the metastore | [Each value has its own key][f-service], wrapped by an RSA key in Key Vault | One active key [per `scope`][v-manager] for many records, wrapped by Transit. It is in the key store, and a copy is in every record |
| **Context binding** | Required: tenant, purpose and object, checked by the authentication of the data | The partition id picks the key, and a record of another partition is refused: [C#][a-partition], [Rust][n-partition]. No associated data in AES-GCM: [C#][a-gcm], [Rust][n-aad] | [No context parameter][f-service]. AES-CBC [without an authentication tag][f-cbc] | One string, `scope`. It is associated data by default and [can be turned off][v-options] |
| **What is needed to read a record** | The record, its context, the key in the KMS and a route to it in the policy | The record, the partition id, [the metastore][a-metastore] and the KMS key | The wrapped key with its id, the value and [the key in Key Vault][f-kv] | The record, its `scope` and the Transit key. The key store is asked first, but [the record is enough][v-readme] |
| **Which KMSs work now** | Transit in Vault and OpenBao | C#: [AWS KMS][a-kms]. Rust: [AWS KMS, AWS Secrets Manager, Vault Transit][n-readme]. OpenBao: not checked | [Azure Key Vault][f-kv] | [Vault Transit][v-readme]. The packages for [AWS][v-aws] and [Azure][v-azure] only reserve the names. OpenBao: not checked |
| **Changing the KMS** | Only the wrapping changes, the data is not encrypted again: [migration](operations/migration.md) | [Several AWS regions][a-kms] at once. Another service: not checked | [An interface][f-port] for your own service. There is no operation that wraps a key again | [Rewrapping][v-rotation] to a new version of the same key. For another Transit key, [one entry per data key][v-changelog] is updated in the store. Another service: not checked |
| **Key cache** | None | System and intermediate keys, for a time you set: [C#][a-cache], [Rust][n-readme] | None in [the code][f-repo] | Data keys, [30 minutes by default][v-options], can be turned off |
| **Batches** | Reading and migration: up to 128 records. Encryption: the same since 0.2.0, not in 0.1.0 | No: [C#][a-session], [Rust][n-session] | Only wrapping of keys, [one request per key][f-kv] | [No][v-api] |
| **Streams** | No, objects up to 16 MiB | No: [C#][a-session], [Rust][n-session] | [Yes][f-streams], in the lower-level service: you wrap and store the key yourself | [No][v-api] |
| **.NET versions** | 10, 11 | C#: [10, 11 and .NET Standard 2.0][a-nuget]. Rust: [8 and 10][n-nuget] | [.NET 6][f-nuget], [out of support][net6] since November 2024 | [8, 9, 10][v-nuget] |
| **License** | Apache-2.0 | C#: [MIT][a-nuget]. Rust: [Apache-2.0][n-nuget] | [MIT][f-nuget] | [Apache-2.0][v-nuget] |
| **External audit** | None | Not checked. [In 2019][a-post] audits were in the plans | Not checked | [None][v-security], as the project says itself |

For the cells "Not checked" about an audit we made one web search for Data Protection, AWS Encryption SDK, Asherah and OpenBao and found no
published report. For F23 we only looked through the repository. A report may exist.

## When to take the other one

### Vault Transit directly

Take it if the data is small, may be sent to the server, and you do not plan to leave this server. There is no library between you and
Vault, and any language can read the data. The binding to a record and the choice of a key stay in your code.

Keyshift works on top of Transit: only the data key goes to the server, not the data. A search index also sends a hash of the value.

### ASP.NET Core Data Protection

Take it for cookies, tokens and links with a limited lifetime. It comes with ASP.NET Core, needs no KMS and changes its keys itself.
Microsoft writes that it is [not primarily meant][d-intro] for storing confidential data indefinitely, although it can be used for this.

### AWS Encryption SDK for .NET

Take it if your keys are in AWS KMS, if the same data is read by applications in other languages, or if one record must be
readable with any of several keys.

### GoDaddy Asherah

Take it if you have many small operations and a KMS call for each is too much, or if you need AWS KMS with several regions. The price is the
metastore: [without its keys the data may become unreadable][a-metastore], so it needs backups.

### F23.EnvelopeEncryption

Take it if you need Azure Key Vault and little code that is easy to read. Look at [the date of the last release][f-nuget], the
.NET version and [the AES-CBC mode][f-cbc]: checking that the data was not changed stays with you.

### Vellum

Take it if you use Vault Transit on .NET 8 or 9, want data keys cached, or want them kept [in a database through EF Core][v-readme].

[nuget-keyshift]: https://www.nuget.org/packages/Levante.Keyshift/0.1.0
[vault-release]: https://github.com/hashicorp/vault/tree/v2.2.3
[bao-release]: https://github.com/openbao/openbao/tree/v2.7.4
[t-docs]: https://developer.hashicorp.com/vault/docs/secrets/transit
[t-api]: https://developer.hashicorp.com/vault/api-docs/secret/transit
[t-encrypt]: https://github.com/hashicorp/vault/blob/v2.2.3/builtin/logical/transit/path_encrypt.go#L131-L203
[t-bao]: https://github.com/openbao/openbao/blob/v2.7.4/internal/builtin/logical/transit/path_encrypt.go#L92-L153
[t-datakey]: https://github.com/hashicorp/vault/blob/v2.2.3/builtin/logical/transit/path_datakey.go#L44-L48
[t-license]: https://github.com/hashicorp/vault/blob/v2.2.3/LICENSE
[t-bao-license]: https://github.com/openbao/openbao/blob/v2.7.4/LICENSE
[t-audit]: https://almond.eu/wp-content/uploads/ETR-PUBLIC-Vault.pdf
[d-nuget]: https://www.nuget.org/packages/Microsoft.AspNetCore.DataProtection/11.0.1
[d-intro]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/introduction
[d-defaults]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/default-settings
[d-config]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/configuration/overview
[d-rest]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/implementation/key-encryption-at-rest
[d-keys]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/implementation/key-management
[d-purpose]: https://learn.microsoft.com/en-us/aspnet/core/security/data-protection/consumer-apis/purpose-strings
[d-api]: https://github.com/dotnet/aspnetcore/blob/v11.0.1/src/DataProtection/Abstractions/src/IDataProtector.cs#L18-L28
[w-nuget]: https://www.nuget.org/packages/AWS.Cryptography.EncryptionSDK/5.0.0
[w-net]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/dot-net.html
[w-concepts]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/concepts.html
[w-keyrings]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/choose-keyring.html
[w-hierarchy]: https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/use-hierarchical-keyring.html
[w-client]: https://github.com/aws/aws-encryption-sdk/blob/v5.0.0/AwsEncryptionSDK/runtimes/net/Generated/AwsEncryptionSdk/ESDK.cs
[tink-languages]: https://developers.google.com/tink/primitives-by-language
[tink-repos]: https://github.com/orgs/tink-crypto/repositories
[a-nuget]: https://www.nuget.org/packages/GoDaddy.Asherah.AppEncryption/0.12.0
[a-design]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/DesignAndArchitecture.md
[a-partition]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/csharp/AppEncryption/AppEncryption/Envelope/EnvelopeEncryptionJsonImpl.cs#L135
[a-gcm]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/csharp/AppEncryption/Crypto/Engine/BouncyCastle/BouncyAes256GcmCrypto.cs#L27
[a-metastore]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/Metastore.md#disaster-recovery
[a-kms]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/KeyManagementService.md#aws-kms
[a-cache]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/docs/KeyCaching.md
[a-session]: https://github.com/godaddy/asherah/blob/104dbfeeb4ef4b02fdb58b1b48cfea9e313d120f/csharp/AppEncryption/AppEncryption/Session.cs#L29-L38
[a-post]: https://www.godaddy.com/resources/news/asherah-opensource-app-encryption-sdk
[n-nuget]: https://www.nuget.org/packages/GoDaddy.Asherah.Encryption/0.50.37
[n-readme]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah-dotnet/README.md#configuration
[n-aad]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah/src/aead.rs#L35-L42
[n-partition]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah/src/session.rs#L404
[n-session]: https://github.com/godaddy/asherah-ffi/blob/a4a203c2a5806a36d49be674c74dddc1711ac850/asherah-dotnet/src/GoDaddy.Asherah.Encryption/IAsherahSession.cs
[f-nuget]: https://www.nuget.org/packages/F23.EnvelopeEncryption/0.4.1
[f-repo]: https://github.com/feature23/EnvelopeEncryption/tree/374f3e8a661847bc977d5a1ff259182afcaa7ed1
[f-service]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/IEnvelopeEncryptionService.cs
[f-cbc]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/AesCbcContentEncryptionService.cs
[f-streams]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/IContentEncryptionService.cs#L42-L69
[f-kv]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption.KeyVault/KeyVaultContentKeyEncryptionService.cs
[f-port]: https://github.com/feature23/EnvelopeEncryption/blob/374f3e8a661847bc977d5a1ff259182afcaa7ed1/F23.EnvelopeEncryption/IContentKeyEncryptionService.cs
[net6]: https://dotnet.microsoft.com/en-us/platform/support/policy/dotnet-core
[v-nuget]: https://www.nuget.org/packages/Vellum.Core/0.4.2
[v-readme]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/README.md
[v-options]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/src/Vellum.Core/VellumOptions.cs
[v-manager]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/src/Vellum.Abstractions/IDekManager.cs
[v-api]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/src/Vellum.Abstractions/IPayloadEncryptor.cs
[v-changelog]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/CHANGELOG.md#040--2026-09-25
[v-rotation]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/docs/kek-rotation.md
[v-aws]: https://www.nuget.org/packages/Vellum.AwsKms
[v-azure]: https://www.nuget.org/packages/Vellum.AzureKeyVault
[v-security]: https://github.com/OkaySire/vellum/blob/865a2679b4cc857e95b032c46b461df61a0c6d75/SECURITY.md?plain=1#L40
