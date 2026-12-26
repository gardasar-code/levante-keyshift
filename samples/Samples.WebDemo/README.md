[Русский](README.ru.md) | **English**

# Web application with PostgreSQL

A minimal API that stores profiles with an encrypted email. It shows how the pieces from the guides fit together:

| What | Where |
|---|---|
| Encrypt first, then one SQL statement; the envelope in `bytea`; the application creates the id | `ProfileService.cs`, `ProfileRepository.cs` |
| The tenant comes from the authenticated user, never from the request | `TenantClaim.cs`, `ProfileEndpoints.cs` |
| Background migration to the current write route, in batches, with a compare on `revision` ([guide](../../docs/operations/migration.md)) | `ProfileMigrationJob.cs` |
| An SDK failure becomes `503` if it is temporary and `500` otherwise, without the reason | `KeyshiftExceptionHandler.cs` |
| Health check of the KMS ([guide](../../docs/operations/health.md)) | `KmsHealthCheck.cs` |

## Run

You need the .NET 11 SDK, the .NET 10 runtime, Docker and the [Aspire CLI](https://aspire.dev/get-started/install-cli/). From the root of
the repository:

```bash
dotnet run --project samples/Samples.AppHost
```

This starts Vault, OpenBao, PostgreSQL, the console demo and this application on <http://localhost:5280>. The stand creates two tenants
and writes a random token for each to a file:

```bash
tokens=samples/Samples.AppHost/.run/web
a="Authorization: Bearer $(cat $tokens/tenant-a.token)"
b="Authorization: Bearer $(cat $tokens/tenant-b.token)"

curl -i -H "$a" --json '{"email":"user@example.invalid"}' localhost:5280/profiles   # 201, the id is in Location
id=...                                                                              # put it here
curl -i -H "$a" localhost:5280/profiles/$id                                         # 200
curl -i -H "$a" -X PUT --json '{"email":"new@example.invalid"}' localhost:5280/profiles/$id   # 204
curl -i -H "$b" localhost:5280/profiles/$id                                         # 404, the tenant is another
curl -i localhost:5280/health/ready                                                 # Healthy
```

`--json` needs curl 7.82 or newer.

## Move the records to OpenBao

While the stand is running, change `ProviderId` of both `Write` routes in `appsettings.json` of this directory from `vault-a` to
`openbao-b`. The application picks up the file without a restart. New records go to OpenBao at once. After about 30 seconds the job
moves the old ones; the log of the application in the Aspire dashboard shows `Migration pass: ... moved`. The records stay readable all
the time.

How the job works:

- **When a full pass finds nothing to do, the job stops and waits for a change of the configuration.** The log says `Nothing to move`. After a
  rotation of the KMS key with `EnableRewrap`, restart the application: the SDK does not see the rotation.
- A temporary failure of the KMS is retried a few times, then the page is left for the next pass. Records of another KMS are delayed but
  not blocked: every page with such a failure costs up to two pauses of `RetryDelay`. A record with a permanent error stays as it is. While passes move nothing, the pause between them grows up to 15 minutes.
- With several instances, only one runs a pass at a time: it holds an advisory lock of PostgreSQL. A pooler such as PgBouncer
  must work in session mode for this. Each instance still makes a full pass of its own, one after another. With `EnableRewrap` each
  pass calls the KMS for every record, so enable the job on one instance only if there are many records.

> **Give all instances the same policy first.** The lock does not help here: an instance with the old `Write` would move the records
> back. When all have the new policy, restart one, so that a final pass finds what the others wrote meanwhile.

`Migration:Enabled` = `false` turns the job off after a restart.

## Change for production

- **Authentication.** `DevelopmentTokenHandler` is for the stand only, and the application refuses to start with it outside
  `Development`. Replace it with your identity provider, for example `AddJwtBearer`, and make sure that the client cannot influence the claim
  `tenant_id`.
- **HTTPS.** The sample listens on HTTP on localhost.
- **Tables.** Create them with a migration tool and under another database role, not at startup.
- **Migration job.** Better a separate process with its own KMS role ([permissions](../../docs/operations/vault.md#permissions)).
- **Limits.** All tenants share the queue of KMS calls. Limit the number of requests of each tenant, for example with the rate limiter
  of ASP.NET Core.
- **Memory.** The application clears its own copy of the email after encryption. The strings and the buffers of the request and the
  response cannot be cleared and stay in memory until garbage collection.
- **Access log.** Record who read which profile: neither the SDK nor the KMS knows the user.
- **Readiness.** It checks only the KMS. Add the database, and decide whether an outage of the KMS must take all instances out of
  balancing ([guide](../../docs/operations/health.md#when-the-kms-is-down-for-everyone)).
- **`NoCheck`.** The stand turns off the revocation check, because its temporary CA publishes no CRL or OCSP. Keep the default.
