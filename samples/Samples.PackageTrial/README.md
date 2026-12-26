[Русский](README.ru.md) | **English**

# Trial of the published packages

An application that installs `Levante.Keyshift` and `Levante.Keyshift.Vault` from nuget.org, as any user does, and checks them with real
servers: HashiCorp Vault, OpenBao and PostgreSQL. Use it to try a release before an update.

## Run

You need Docker, OpenSSL 3 and the .NET 11 SDK with the .NET 10 runtime. From the root of the repository:

```bash
samples/Samples.PackageTrial/try.sh
```

Another version, `0.1.0-rc.1` or later:

```bash
samples/Samples.PackageTrial/try.sh 0.1.0-rc.1
```

The script starts the servers in containers with random passwords and a temporary CA, runs the application and deletes the containers. It takes
less than a minute after the images are downloaded. The exit code is 0 only if every check passed.

## What is checked

| Step | Check |
|---|---|
| 1 | 400 profiles of two tenants are written to PostgreSQL and read. There is no email in plaintext in the table |
| 2 | A record of another tenant, a record moved to another profile and a damaged record are refused. The rest of the batch is read |
| 3 | The key is rotated in Vault |
| 4 | The Vault token is replaced and the old one is revoked at once |
| 5 | Vault hangs. A request ends with the temporary error `ProviderTimeout` after `OperationTimeout`, and after the outage the work goes on by itself |
| 6 | The write route is switched to OpenBao in a file, without a restart. A job moves the records and does not overwrite the ones that the application changes meanwhile |
| 7 | Vault is destroyed together with its keys. Every profile is read through OpenBao |

During steps 3 to 7 eight workers read and write half of the profiles without a pause. A wrong value or a permanent error fails the trial,
a temporary error is allowed only in step 5.

## What is not checked

- Long work and high load: the whole run takes seconds. [Performance](../../docs/development/performance.md) has the measurements.
- The revocation check of certificates: the temporary CA has no CRL or OCSP, so it is turned off here. Keep it on in production.
- The package `Levante.Keyshift.Vault.StrictTls`, a client certificate, Vault Agent, Kubernetes.
- Your own data, load and network. Try the packages in your application as well.

A web application to work with by hand: [Samples.WebDemo](../Samples.WebDemo/README.md).
