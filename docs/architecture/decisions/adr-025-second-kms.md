[Русский](adr-025-second-kms.ru.md) | **English**

# ADR-025. Second KMS adapter: AWS KMS

Status: accepted, [#150](https://github.com/gardasar-code/levante-keyshift/issues/150).

## Context

The only adapter is Transit of Vault and OpenBao. Changing the KMS through configuration is the main idea of the SDK, but with real
servers it was checked only between two servers with the same API. A KMS with another API shows whether the port is general enough.

**The demand is not proved.** Nobody has asked for a cloud KMS in the issues of the project, except the project itself. NuGet downloads
show only that the packages of the clouds are used: on 27 December 2026 `Azure.Security.KeyVault.Keys` had 157 million,
`AWSSDK.KeyManagementService` 102 million and `Google.Cloud.Kms.V1` 8 million. Many of them come from other packages and builds.

Two options are excluded from the start: wrapping with RSA, which cannot be bound to the context, and an automatic switch to another KMS.

## Decision

**Go: AWS KMS, in a separate package `Levante.Keyshift.AwsKms`**, on one condition: the project gets an AWS account for tests. No emulator
we tried proves rotation, see [How CI tests it](#how-ci-tests-it). Without the account the answer is no-go: we would release an adapter
that has never seen its KMS.

1. The key is always a symmetric KMS key. The binding is always on, there is no setting to turn it off.
2. `ContextBinding` goes into the encryption context as one pair: `keyshift-binding` and the SHA-256 of
   [ADR-013](adr-013-wrap-context-binding.md) in hexadecimal. The tenant, the purpose and the object are never sent.
3. `Unwrap` always names the key from the options. KMS then refuses a ciphertext of another key.
4. `Rewrap` is `ReEncrypt` with the same key and the same context on both sides. The result is `Unchanged` when `SourceKeyMaterialId`
   and `DestinationKeyMaterialId` are equal. If one of them is missing, the adapter refuses.
5. AWS KMS has no batches. The adapter sends the requests of one batch in parallel, within its own limit.
6. The package depends on the AWS SDK for .NET. Other packages of Keyshift do not get it.

Wire v1, the AAD and `IKeyWrappingProvider` do not change.

## Comparison

From the documentation and the price lists on 27 December 2026. Prices are in US dollars, for the first tier.

| | AWS KMS | Azure Key Vault Premium, Managed HSM | Google Cloud KMS |
|---|---|---|---|
| Binding to the context | [Encryption context](https://docs.aws.amazon.com/kms/latest/developerguide/encrypt_context.html), used as AAD | `aad` in the [request](https://learn.microsoft.com/en-us/rest/api/keyvault/keys/encrypt/encrypt), only with AES-GCM. AES-KW and RSA cannot bind | [AAD](https://docs.cloud.google.com/kms/docs/additional-authenticated-data) up to 64 KiB |
| Binding in the audit log | In clear text | Not studied | Not logged |
| Rewrap inside the KMS | [`ReEncrypt`](https://docs.aws.amazon.com/kms/latest/APIReference/API_ReEncrypt.html), with a context for each side | None: decrypt and encrypt | None: [decrypt and encrypt](https://docs.cloud.google.com/kms/docs/re-encrypt-data) |
| Is the wrapping on the latest version | Both material ids are in the answer | The version is in `kid`, the adapter has to store it | `usedPrimary` in the [answer](https://docs.cloud.google.com/kms/docs/reference/rest/v1/projects.locations.keyRings.cryptoKeys/decrypt) of `decrypt` |
| Batches | None | None | None |
| Wrapped key | Opaque, up to 6,144 bytes | We would define the layout: version, `iv`, `tag`, data | Opaque |
| Default quota | [10,000–100,000 requests per second](https://docs.aws.amazon.com/kms/latest/developerguide/requests-per-second.html) for an account and region | [2,000 per 10 seconds](https://learn.microsoft.com/en-us/azure/key-vault/general/service-limits) for a vault. Managed HSM: [about 2,000 per second](https://learn.microsoft.com/en-us/azure/key-vault/managed-hsm/scaling-guidance) for AES-KW, no number for AES-GCM | [60,000 per minute](https://docs.cloud.google.com/kms/quotas) for software keys, 30,000 for HSM, not a hard limit |
| Requests | [$0.03 per 10,000](https://aws.amazon.com/kms/pricing/) | $0.03 or $0.15 per 10,000: the [price page](https://azure.microsoft.com/en-us/pricing/details/key-vault/) does not name AES keys. Managed HSM: $3.20 per hour for a pool | [$0.03 per 10,000](https://cloud.google.com/kms/pricing) |
| Key per month | $1, and $1 more for each of the first two rotations | From $1 for each version in use | About $0.06 for each software version, $1 for HSM |
| Other regions | [Multi-Region keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html) | A paired region, [read-only](https://learn.microsoft.com/en-us/azure/key-vault/general/disaster-recovery-guidance) after a failover by Microsoft. Managed HSM: a second region | Locations that span several regions |
| Packages in an application | 4 | 10 | 19 |
| Native AOT, .NET 11, macOS arm64 | No warnings, +5.3 MB | No warnings, +7.9 MB | 20 warnings, +12.7 MB |

The last two rows were measured: `AWSSDK.KeyManagementService` 4.1.101, `Azure.Security.KeyVault.Keys` 4.11.0 with `Azure.Identity`
1.21.0, and `Google.Cloud.Kms.V1` 3.28.0, each in an empty application of 5.2 MB. The published AWS and Google applications encrypted and
decrypted with emulators. The Azure one was only published, not run.

**Why AWS.** It is the only one with a rewrap that keeps the binding. Its quota is enough for one request per record. Its SDK adds the
least and has no AOT warnings.

**Why not Azure now.** AES keys in ordinary vaults need the Premium tier. 200 requests per second for a vault are few for one request per
record: 100 records take half a second of the whole quota. The API has the field `aad`, but we found no text that says a vault checks it.

**Why not Google now.** Its binding is the best of the three: any bytes, and not in the log. But its SDK does not pass our rule for
Native AOT without warnings, and it is used the least.

## Answers

### Context in the audit log

Keyshift sends only a hash, but there is no secret in it. Whoever reads CloudTrail can:

- see that two calls concern the same record;
- confirm a guess, if they already know the tenant, the purpose and the object identifier.

Vault and OpenBao are stricter by default: they [write](https://developer.hashicorp.com/vault/docs/audit) most strings to the audit log as
an HMAC with a secret salt. An HMAC key of our own would be one more secret to keep, so we accept this risk and document it.

### Rewrap

Transit cannot rewrap a bound key inside the server (ADR-013), AWS KMS can. **But the data key still leaves the KMS during a migration**:
the core unwraps every new wrapping of a bound key and compares it with the commitment ([T7](../threat-model.md)). We do not propose to
remove this check. So one record takes two requests, `ReEncrypt` and `Decrypt`, instead of three, and the migration role still needs
`kms:Decrypt`. A record that is already on the latest version takes one request.

### Batches

100 records are 100 requests, whatever the adapter does. Only the time can be reduced. The prototype read 100 records through the core,
with 12 ms added to each request. Three runs of 7 measurements:

| Adapter | Medians of the runs | All measurements |
|---|---|---|
| Without `Batch`: the core calls one by one | 1,391–1,432 ms | 1,379–1,438 ms |
| 16 parallel requests inside the adapter | 100–104 ms | 95–109 ms |
| 64 parallel requests inside the adapter | 35–36 ms | 32–218 ms |

So the adapter should declare `Batch`. This stretches [ADR-018](adr-018-batch-operations.md): it means one request by a batch, and so does
the documentation of `IBatchKeyWrappingProvider`. The signature does not change, the meaning does. This is question 2 for the owner.

After the first transient failure the adapter must not start the remaining requests, otherwise a batch would wait for a KMS that is down
many times. The core does the same for single calls.

### Keys and route validation

`Keys` in the options maps a logical `KeyId` to an ARN. `IKeyRouteValidator` answers from this list, without the network, as
[ADR-016](adr-016-local-route-check.md) requires. An ARN of another region is an error at startup.

A key ARN is recommended. An alias ARN is needed for `{tenant}`, because KMS chooses the identifiers of keys itself. **An alias must not be
moved to another key**: every old record would be refused. Two emulators did refuse. For a new key, use a new `KeyId` and a migration.

A key per tenant costs at least $1 per month. By default an account can have
[100,000 keys](https://docs.aws.amazon.com/kms/latest/developerguide/resource-limits.html) in a region.

### Limits and price

| Load | Requests | Price |
|---|---|---|
| Write or read 1 million records | 1 million | $3 |
| Move 1 million records from Transit | 2 million: wrap and verify | $6 |
| Read 100 records per second for 30 days | 259 million | $778 |

The quota is shared by all applications of the account and by the AWS services that use its keys. In most regions it is 10,000 per second.
Throttling is reported as `ProviderUnavailable` and is retried within the deadline.

Wire v1 allows 16,384 bytes for a wrapped key, KMS returns at most 6,144. The real size for a key of 32 bytes was not measured.

### Authentication

The adapter uses the credential chain of the AWS SDK and has no settings for access keys. Two things were found:

- **Service accounts in EKS (IRSA) need one more package**, `AWSSDK.SecurityToken`. With Native AOT the application also has to register
  it, otherwise the first call fails with `MissingRuntimeDependencyException`. After the registration the request reached an emulator,
  which refused our fake token. Other sources, such as EKS Pod Identity and instance roles, were not checked.
- **An environment variable can redirect the adapter.** With the default settings the SDK sent a request to the address from
  `AWS_ENDPOINT_URL_KMS`, although the region was set in code. With `IgnoreConfiguredEndpointUrls` it did not. The adapter must turn this on.

Signing the requests ourselves instead of using the SDK would mean our own code for every source of credentials.

### Several regions

A related multi-Region key in another region decrypts the same ciphertext. For Keyshift this is a new `Region` and ARN under the same
`ProviderId`: the records and the policy stay the same. The operator does it, with a restart. The adapter never does it by itself
([ADR-007](adr-007-fail-closed.md)). An existing key cannot become a multi-Region key, so this is decided when the key is created. All of
this is from the documentation and was not checked.

### How CI tests it

| Level | What it proves | What it does not |
|---|---|---|
| Our own model of KMS inside the test process, on every PR | The whole contract with rotation, errors, timeouts, limits | That we understood KMS correctly |
| [local-kms](https://github.com/nsmithuk/local-kms) in a container, on every PR | Requests of the real SDK, the binding, migration to Transit and back | Rotation, permissions, quotas, error codes, the size of a wrapped key |
| A real AWS account, started by hand before a release | Rotation, error codes, permissions, the size | Behavior under a high load |

The emulators were run in containers on 27 December 2026 with a prototype of the adapter and `KeyWrappingProviderContract`:

| Emulator | Licence | `VerifyAllAsync` | `VerifyRewrapAsync` after a rotation |
|---|---|---|---|
| local-kms 4.0.0-rc.2 | MIT | Passes | Fails: `ReEncrypt` reports the current material as the source |
| local-kms 3.11.7 | MIT | Fails: no material ids | Fails: it cannot rotate on demand |
| moto 5.2.7 | Apache-2.0 | Fails: no material ids | Fails: no material ids |
| Floci 2.7.0 | MIT | Fails: no material ids | Fails: no material ids |
| Our own model, written from the API reference | — | Passes | Passes |

All of them check the context, and `ReEncrypt` can change it. The one that passes is a release candidate, and it answers a wrong context
with 500, while KMS documents 400. LocalStack was not tried: its new versions
[require an account](https://blog.localstack.cloud/the-road-ahead-for-localstack/).

A real account does not need stored secrets: GitHub Actions can
[get a role for a short time](https://docs.github.com/en/actions/how-tos/secure-your-work/security-harden-deployments/oidc-in-aws) through
OIDC. Pull requests from forks must not start this workflow. One key costs $1–3 per month. It allows 25 rotations on demand, after that the
tests need a new key.

## Public API

A sketch, the names may change:

```csharp
services.AddKeyshiftAwsKms("aws-kms", configuration.GetSection("Providers:aws-kms")); // or Action<AwsKmsOptions>

public sealed class AwsKmsOptions
{
    public string Region { get; set; }
    public Uri? Endpoint { get; set; }            // VPC endpoint or emulator
    public bool AllowInsecureHttp { get; set; }   // test stands only
    public bool EnableRewrap { get; set; }        // migration role only
    public IList<AwsKmsKeyOptions> Keys { get; }
    // OperationTimeout, MaxRetries, RetryBaseDelay, MaxConcurrency, MaxQueueLength: as in the Transit adapter
}

public sealed class AwsKmsKeyOptions
{
    public string KeyId { get; set; }             // logical name from the policy, may contain {tenant}
    public string KeyArn { get; set; }            // key ARN, or alias ARN for {tenant}
}
```

The public API has no types of the AWS SDK.

**In the first version:** symmetric keys, the binding, rewrap, batches of parallel requests, templates for tenants, telemetry, Native AOT.

**Not in it:** RSA, creating and rotating keys, a second region, data keys generated by KMS, FIPS settings, `StrictTls`, access keys in the
options.

## Impact

| Threat | What changes |
|---|---|
| S1, T8 | The address comes only from the options, `AWS_ENDPOINT_URL*` is ignored |
| E2 | The SDK follows redirects by default. The adapter passes its own HTTP handler, where they are off |
| I2, I3 | KMS errors contain ARNs, as the emulators showed. The adapter does not pass them on, not even as an inner exception. The hash of the context is in CloudTrail |
| I4, R6 | The SDK parses the answer itself. The adapter can zero the buffer it receives, but not the copies inside the SDK. This is worse than in the Transit adapter |
| D4 | The quota is also shared with other applications of the account |
| N1 | CloudTrail shows the role, the key and the request, but not the user |
| B6 | The AWS packages join the supply path of those who install the adapter |

The hybrid key exchange needs no code: the KMS endpoint in Frankfurt chose `X25519MLKEM768` for OpenSSL 3.5.5. .NET connected to it with
the revocation check on, from macOS and from a Linux container.

**Dependencies.** Only the new package gets them: `AWSSDK.KeyManagementService`, which brings `AWSSDK.Core`, `AWSSDK.Extensions.Numerics`
and `System.IO.Hashing`. New versions of the AWS SDK are frequent, so the package needs a rule for updates.

**Existing packages.** Their code and format do not change. With "yes" to question 2, one sentence changes in the documentation of
`IBatchKeyWrappingProvider`.

## How acceptance is proved

| Criterion | Proof |
|---|---|
| The adapter passes `KeyWrappingProviderContract` | Our model and local-kms on every PR, a real KMS with a rotation before a release |
| Migration to Transit and back | A test with Vault and local-kms in containers, single records and batches. The prototype has moved one record both ways with Vault 2.2.3 |
| Configuration is enough to change the KMS | The sample application switches the write route without a change of code |
| Native AOT | The existing script publishes the adapter too, without warnings, and runs it |
| The environment cannot redirect the adapter, errors have no ARNs | Unit tests |

## Alternatives

- **No-go, only the sample of an adapter.** Costs nothing: `Samples.CustomAdapter` already shows how to write one. But the main idea of the
  SDK stays unproved, and each user has to find the traps above alone. The right choice if there is no test account.
- **Google Cloud KMS.** A better binding. Needs its REST API without the SDK, or no Native AOT in this package.
- **Azure Key Vault Premium with AES-GCM.** Perhaps the largest audience. The quota is small, the layout of the wrapping is ours to
  maintain, and a real vault has to show first that it checks `aad`.
- **Several clouds at once.** Three SDKs and three accounts for one maintainer.

## Questions for the owner

On 27 December 2026 the owner accepted all recommendations below. The implementation starts when the account is ready.

1. **Will there be an AWS account for tests, for a few dollars per month?** Recommended: yes. Without it, no-go.
2. **May `Batch` mean parallel requests inside the adapter?** Recommended: yes, and refine ADR-018. Otherwise reading 100 records took 14
   times longer in the measurement.
3. **Does the package depend on `AWSSDK.SecurityToken`?** Recommended: yes, otherwise IRSA does not work without an extra step. With Native
   AOT one line of registration in the application remains, it goes into the documentation.
4. **Is the hash of the context in CloudTrail acceptable?** Recommended: yes, with a warning in the documentation.
5. **Preview or stable at first?** Recommended: preview, until somebody has used it with a real account. ADR-014 gives all packages one
   version, so this needs a decision.

## Consequences and revisit condition

The project gets a second API to follow, frequent updates of the AWS SDK and a small bill. The prototype fitted into the port without
changes, only the meaning of a batch was too narrow.

**The real KMS was not checked**, except for opening a TLS connection. Permissions, quotas, delays, rotation, the size of a wrapped key and
multi-Region keys are known only from the documentation.

Revisit the choice of the KMS when somebody describes a system on Azure or Google that needs Keyshift, or when `Google.Cloud.Kms.V1` is
published without AOT warnings. Revisit the whole decision if the real KMS does not return different material ids after a rotation.
