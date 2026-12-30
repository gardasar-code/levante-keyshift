[Русский](CHANGELOG.ru.md) | **English**

# Changelog

All notable changes to the `Levante.Keyshift*` packages are recorded in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows
[Semantic Versioning](https://semver.org/). Package versions, the format version (`format_version`) and KMS key versions
are independent. Rules for keeping the changelog are in [CONTRIBUTING.md](CONTRIBUTING.md#changelog).

## [Unreleased]

### Changed

- **Samples and landing page:** the samples install `0.2.0`, and the EF Core package on the landing page leads to nuget.org (#229).
- **nuget.org:** the `Levante.Keyshift` prefix is reserved, and the packages carry the reserved prefix mark (#143).

## [0.2.0] - 2026-12-28

No breaking changes for applications. Update all `Levante.Keyshift*` packages together. The record format is the same: 0.1.0 and 0.2.0 read
each other's records. Add `Indexes` to a policy only when every instance runs 0.2.0, and remove it before going back: 0.1.0 does not accept such a
policy. The contract tests of your own adapter have become stricter, see "Changed". There has been no independent audit.

### Added

- **Documentation:** [getting started](docs/getting-started.md) with a local Vault and [testing your application](docs/testing.md) with
  and without a KMS (#165).
- **Data for a partner:** a [guide](docs/operations/exchange.md) and a sample that encrypts an export with the original `age` and a hybrid
  post-quantum key for somebody without access to your KMS. The packages do not change (#162).
- **Files larger than 16 MiB:** a [guide](docs/operations/large-objects.md) and a sample that store a file as ordinary records with a manifest and
  bounded memory, read a range and refuse a file with a missing, moved or old part. The packages do not change (#209).
- **Batches:** `IEnvelopeEncryptor.EncryptBatchAsync` encrypts up to 128 records with one KMS request per key and returns an envelope or
  an error for each. With 8 callers and groups of 128 it is 11–15 times faster than single calls, for one record there is no gain. Your own
  implementations of the interface keep compiling, there the method throws `NotSupportedException` (`LKS5105`) (#149).
- **Tests of adapters:** `TestSecretKey` in `Levante.Keyshift.Testing` creates data keys, so your tests can call `WrapAsync` and
  `UnwrapAsync` of an adapter directly. `KeyWrappingProviderContract.VerifyWrapIsRandomizedAsync` finds an adapter whose wraps of one
  key are the same. Call it if your encryption needs a new nonce each time (#159).
- **Key rotation:** `EnvelopeFormat.ReadUnverifiedWrappedKey` and `VaultTransitCiphertext.TryReadUnverifiedKeyVersion` show the Transit key
  version of a record without the KMS: [count the records left on an old version and migrate only
  them](docs/operations/migration.md#count-the-records-by-key-version). The value is not authenticated, so a full pass still decides
  whether `min_decryption_version` may be raised (#185).
- **Strings:** `EncryptStringAsync` and `DecryptStringAsync` for `IEnvelopeEncryptor`. They clear their temporary UTF-8 copy and reject a damaged
  string or data that is not UTF-8 with `LKS5106` instead of replacing characters. The records are the same as from the byte methods.
  A string itself cannot be cleared, so keep keys and passwords in bytes (#195).
- **EF Core, experimental:** the new package `Levante.Keyshift.EntityFrameworkCore` encrypts and decrypts properties of entities in batches:
  a page of 100 rows is one KMS call. Every envelope is bound to the tenant and the primary key, plaintext stays out of the change
  tracker, the log and the database, and a query without a tenant filter gives an error and not the data of others:
  [guide](docs/operations/ef-core.md) (#148).
- **Search on an encrypted field, experimental (`LKS9003`):** `ISearchIndexer` calculates an index of 32 bytes that is the same for equal
  values of one tenant and purpose, so a database can search by an exact value and keep it unique. The key stays in the KMS. Off until a
  policy has `Indexes`. **An index discloses which records are equal:** read [when it must not be used](docs/operations/search.md). For
  adapters: `IIndexKeyProvider`, `ProviderCapabilities.SearchIndex` and `KeyWrappingProviderContract.VerifySearchIndexAsync` (#151).
  The application does not start if the index key is also used for data or for another index, also under another name (`LKS5224`) or through another
  provider of the same server (#215).

### Changed

- **Adapter contract:** `VerifyRewrapAsync` with a rotation now also fails for an adapter that keeps wrapping new keys with the old
  version, single or in a batch, if it declares `Rewrap`. Such an adapter used to pass. If yours fails, wrap new keys with the
  latest version; if it caches the version, the `rotate` step of the test must return only after the cache has expired (#159).
- **README and website:** a table shows what the project covers: records, the connection to the KMS and data for a partner, and where each
  protection ends (#164).
- **Website:** the landing page has a new design in English and Russian: scenes show what a thief reads in a record, where a key lives,
  how two layers break and what a quantum computer changes. The page and the documentation share colors, are light by default and
  remember a switch to dark (#176).
- **Samples and landing page:** the samples use the stable packages, and the install commands no longer need `--prerelease` (#157).
- **Packages:** the descriptions and tags name key rotation, crypto agility and Vault Transit, so that a search on nuget.org finds the
  packages by these words (#181).

### Fixed

- **Vault adapter:** with the default `OperationTimeout`, a TLS handshake that the server never answered failed all operations started in
  the next 5 seconds. The connection is now replaced after 5 seconds, not 10 (#192).

### Documentation

- **Security:** [how to forbid memory dumps](docs/operations/security.md#forbid-memory-dumps) of a process with keys: which setting closes which
  way, the cost and the limits. The Kubernetes sample sets `DOTNET_EnableDiagnostics=0` (#194).
- **Telemetry:** a Prometheus query that tells "nobody reads from the old route" from
  ["there is no data"](docs/reference/telemetry.md#zero-or-no-data) (#185).
- **New guide:** [deleting the data of a tenant](docs/operations/tenant-deletion.md) by deleting its key: the order of steps, a reversible
  rehearsal, what stays readable (#188).
- **New guide:** [moving from F23, Asherah or Vellum](docs/operations/from-another-library.md) without stopping the application: the
  order, a background job that does not lose updates, and what each library needs until the end. Checked with the real packages (#196).
- **Comparison:** [a page](docs/comparison.md) compares Keyshift with Vault Transit, Data Protection, AWS Encryption SDK, Asherah,
  F23.EnvelopeEncryption and Vellum, and says when Keyshift does not fit (#201).
- **KMS backup and restore:** a new [guide](docs/operations/kms-backup.md) with steps checked on Vault and OpenBao: what to keep, when to
  take a snapshot, how to restore on a new server and which records a stale snapshot loses (#197).

## [0.1.0] - 2026-12-26

The first stable version. The section repeats the main changes of the release candidate for those who update from `0.1.0-preview.5`.
The full list is in [0.1.0-rc.1](CHANGELOG.md#010-rc1---2026-12-26). The packages have the same code as `0.1.0-rc.1`. No independent audit
has been done.

### Added

- **Compatibility:** every later version reads records of Wire v1, including the ones written by previews. In 0.1.x the public API,
  the settings and the names of metrics stay compatible. The exceptions are the experimental `Levante.Keyshift.Vault.StrictTls` and, if
  there is no other way, a fix of a vulnerability: [compatibility](docs/reference/compatibility.md) (#139).
- **Format:** `EnvelopeFormat.ReadUnverifiedRoute` returns the provider, key and algorithm of a record without the KMS, for example to
  count the records left on an old route (#140).
- **Tests of applications:** `SensitiveBuffer.CopyFrom` and public constructors of `DecryptBatchResult` and `DecryptItemResult` let a
  test double of `IEnvelopeEncryptor` return data (#140).
- **Adapter contract:** a new overload of `KeyWrappingProviderContract.VerifyRewrapAsync` checks that the new wrapped key still holds
  the same data key (#136).
- **Samples:** [a web application with PostgreSQL](samples/Samples.WebDemo/README.md) (#141), [a KMS adapter of your
  own](samples/Samples.CustomAdapter/README.md) (#146) and [a trial of the published packages](samples/Samples.PackageTrial/README.md)
  with Vault, OpenBao and PostgreSQL under load (#171).
- **Operations:** guides to [Kubernetes with Vault Agent](docs/operations/kubernetes.md) (#145) and to a
  [health check of the KMS](docs/operations/health.md) (#147).

### Changed

- **Breaking: settings.** An unknown name, an empty value, `null` in place of a number, flag, time or mode, an empty section of a
  provider, `Tenants` that is empty or has no `Mode`, and a value in place of a section are errors in `Keyshift` and in the
  section of the Vault adapter: at startup the host does not start, on reload the previous policy stays (`LKS5217`, `LKS5422`). A
  mistake in `Tenants` used to open the policy to every tenant. Check these sections for names of your own before the update (#158).
- **Breaking: batches.** `DecryptBatchItem` is now `DecryptItemResult`, `MigrateBatchItem` is `MigrateItemResult` (#140).
- **Breaking: adapters.** `IBatchKeyWrappingProvider.UnwrapBatchAsync` returns `UnwrapBatchResult` for each item instead of
  `KeyshiftException?`: return `new UnwrapBatchResult(error)` for a rejected item and `default` for an unwrapped one (#140).
- **Breaking: test KMS.** `KeyWrapPaddedProvider` is no longer public. Use `InMemoryKeyWrappingProvider` (#140).
- **Breaking: Vault adapter.** `TokenRefreshInterval` may be at most 1 hour (`LKS5407`): with a longer one the host does not start.
  The value `10` means 10 days: write 10 seconds as `00:00:10` (#155).
- **Packages:** `Levante.Keyshift` and `Levante.Keyshift.Testing` require the exact version of `Levante.Keyshift.Abstractions` they
  were built with. Update all `Levante.Keyshift*` packages together: NuGet reports mixed versions as `NU1107` or `NU1608` (#136).
- **Vault adapter:** the host does not start with `LKS5406` if `CaCertificateFile` has no readable certificate (#136).
- **Adapter contract:** `VerifyCancellationAsync`, and so `VerifyAllAsync`, also checks unwrap and rewrap (#136).
- **Telemetry:** a passed deadline is recorded in `keyshift.vault.request.duration` with the `status` value `timeout`, not `canceled`.
  Check dashboards and alerts that use `canceled` (#136).
- **Status:** the packages are no longer a preview. `Levante.Keyshift.Vault.StrictTls` stays experimental (`LKS9001`) and may change in
  any version (#142).

### Fixed

- **Vault adapter:** a connection that went silent, for example after a failure of a load balancer, no longer stops all requests to the
  KMS for many minutes, and one TLS handshake without an answer no longer holds the other operations (#136).
- **Vault adapter:** a reset connection and a DNS failure are retried like other connection failures (#136).
- **Vault adapter:** a request to a disposed provider ends with a temporary `ProviderUnavailable`, not with
  `ObjectDisposedException` (#155).
- **Format:** a record of a future format version or algorithm is reported as `UnsupportedFormat`, not as damaged (#155).

### Build

- **API:** the public API of all packages is recorded in `PublicAPI.Shipped.txt`, and `dotnet pack` compares the packages with
  `0.1.0-rc.1` (#156, #157).

## [0.1.0-rc.1] - 2026-12-26

### Added

- **Compatibility:** every later version reads records of Wire v1, including the ones written by previews. What may change in the
  packages is described in [compatibility](docs/reference/compatibility.md) (#139).
- **Format:** `EnvelopeFormat.ReadUnverifiedRoute` returns the provider, key and algorithm of a record without the KMS, for example to
  count the records left on an old route (#140).
- **Tests of applications:** `SensitiveBuffer.CopyFrom` and public constructors of `DecryptBatchResult` and `DecryptItemResult` let a
  test double of `IEnvelopeEncryptor` return data (#140).
- **Adapter contract:** a new overload of `KeyWrappingProviderContract.VerifyRewrapAsync` takes a function that rotates the key and
  checks that the new wrapped key still holds the same data key. `VerifyAllAsync` does not include this check (#136).
- **Telemetry:** `keyshift.vault.request.duration` has the `status` value `timeout`: the operation deadline has passed. It used to be
  recorded as `canceled`, which now means only a cancellation by the caller. Check dashboards and alerts that use `canceled` (#136).
- **Samples:** a web application with PostgreSQL in the Aspire stand: an encrypted column, the tenant from authentication, a background
  migration that survives failures of the KMS and the database, errors without the reason:
  [Samples.WebDemo](samples/Samples.WebDemo/README.md) (#141).

### Changed

- **Breaking: settings.** An unknown name, an empty value, `null` in place of a number, flag, time or mode, an empty section of a
  provider, `Tenants` that is empty or has no `Mode`, and a value in place of a section are errors in `Keyshift` and in the
  section of the Vault adapter: at startup the host does not start, on reload the previous policy stays (`LKS5217`, `LKS5422`). A
  mistake in `Tenants` used to open the policy to every tenant. The error has the path of the setting but not its value. Check
  these sections for names of your own before the update (#158).
- **Breaking: batches.** `DecryptBatchItem` is now `DecryptItemResult`, `MigrateBatchItem` is `MigrateItemResult` (#140).
- **Breaking: adapters.** `IBatchKeyWrappingProvider.UnwrapBatchAsync` returns `UnwrapBatchResult` for each item instead of
  `KeyshiftException?`: return `new UnwrapBatchResult(error)` for a rejected item and `default` for an unwrapped one (#140).
- **Breaking: test KMS.** `KeyWrapPaddedProvider` is no longer public. Use `InMemoryKeyWrappingProvider` (#140).
- **Packages:** `Levante.Keyshift` and `Levante.Keyshift.Testing` require the exact version of `Levante.Keyshift.Abstractions` they
  were built with. Update all `Levante.Keyshift*` packages together: NuGet reports mixed versions as `NU1107` or `NU1608` (#136).
- **Vault adapter:** the host does not start with `LKS5406` if `CaCertificateFile` has no readable certificate. Such a file used to
  fail the first request (#136).
- **Adapter contract:** `VerifyCancellationAsync`, and so `VerifyAllAsync`, also checks unwrap and rewrap. An adapter that ignores
  cancellation there now fails the contract (#136).
- **Breaking: Vault adapter.** `TokenRefreshInterval` may be at most 1 hour (`LKS5407`): with a longer one the host does not start.
  The value `10` means 10 days: write 10 seconds as `00:00:10` (#155).

### Fixed

- **Vault adapter:** a connection that went silent, for example after a failure of a load balancer, no longer stops all requests to the
  KMS for many minutes. The adapter checks it with HTTP/2 pings and opens a new one (#136).
- **Vault adapter:** one TLS handshake without an answer no longer holds the other operations: it ends after `OperationTimeout` (#136).
- **Vault adapter:** a reset connection and a DNS failure are retried like other connection failures. A refused server certificate
  still is not; a refusal of the client certificate may be, if the server resets the connection (#136).
- **Vault adapter:** an operation that is running while the provider is disposed finishes its current request to the KMS (#136). Any later
  request ends with a temporary `ProviderUnavailable`, not with `ObjectDisposedException` (#155).
- **Telemetry:** `keyshift.vault.tls.info` no longer reports a disposed provider (#136).
- **Settings:** `null` in a key or provider name is reported as an error of that setting (`LKS5214`, `LKS5215`, `LKS5410`,
  `LKS5411`), not as an unhandled exception (#136).
- **Vault adapter:** the buffer with the token is zeroed also when reading the token file fails halfway (#136).
- **Format:** a record of a future format version or algorithm is always reported as `UnsupportedFormat`. If its other fields also
  differed from Wire v1, it used to be reported as damaged (#155).

### Build

- **Compatibility:** `dotnet pack` compares the packages with the latest version on nuget.org and fails on an incompatible API
  change (#136).
- **Release scripts:** the release check requires a changelog section, not a mention of the version; the SBOM script refuses a
  directory with several versions of a package (#136).
- **Release scripts:** the owner runs the release check on a local tag, before the push that publishes the packages. It also refuses an
  empty changelog section and a working copy that differs from the tag, and for a stable version `--prerelease` in the README (#155).

### CI and infrastructure

- **Release:** a manual run on a tag is a dry run too; only a pushed tag publishes (#136).
- **CI:** a new push to `main` no longer cancels the checks of the previous one (#136).
- **CI:** the script that chooses the checks of a PR comes from the target branch, so a PR cannot turn off its own checks (#155).
- **Secret scan:** gitleaks is updated to 8.30.1 (#136).

### Tests

- **Native AOT:** CI publishes an application with `Levante.Keyshift` and `Levante.Keyshift.Vault` for `net10.0` and `net11.0` and runs
  it against Vault and OpenBao over TLS. A trimming or AOT warning fails the check (#144).
- **Packages:** tests check exact versions, absolute links in the package README and the error reference against the code (#136).
- **Vault adapter:** tests cover broken connections, the queue, the pauses between retries, the token file, the limits of the
  connection pool, and zeroing of the token and response buffers after a failed read (#136).
- **Core:** tests check a new data key after re-encryption, one policy snapshot in migrations and batches, refusals before the KMS is
  called, wrong answers of a provider, texts of refusals, migration metrics and spans, and zeroing of
  decrypted data when a batch read is canceled (#136).
- **Strict TLS:** tests check RSA client signatures with SHA-256, SHA-384 and SHA-512, a connection reset and the check of the agreed
  group (#136).

### Documentation

- **Your own adapter:** a sample of a KMS adapter with contract and failure tests, and the steps to write one:
  [Samples.CustomAdapter](samples/Samples.CustomAdapter/README.md). Not for production (#146).
- **Sample and landing page:** the sample installs `0.1.0-preview.5`, and the landing page shows the strict TLS package (#58).
- **Settings:** the reference lists the allowed values of the Vault adapter settings and explains that `OperationTimeout` limits one
  request to Transit: rotation of a key with `ContextBinding` takes two (#136).
- **Telemetry:** the reference lists the values of `status` (#136).
- **Errors:** `LKS5421` is in the error reference (#136).
- **README:** the link to the second layer with another cipher works on nuget.org (#136).
- **Acceptance and audit:** pass criteria instead of test counts; the strict TLS package is in the audit scope (#136).
- **API reference:** the website describes the public types of `Levante.Keyshift.Vault.StrictTls` (#136).
- **Landing page:** the hybrid TLS diagram says that Keyshift does not require the hybrid group by default and names the package that
  does. The key life diagram is no longer garbled in windows about 768 px wide, and without JavaScript the page has no empty
  blocks (#136).
- **Website:** secondary text and code in the documentation have enough contrast in both themes (#136).
- **Operations:** a recipe for a [health check of the KMS](docs/operations/health.md): readiness, load on the KMS, caching, read-only
  routes, an outage of the KMS (#147).
- **Kubernetes:** a [guide](docs/operations/kubernetes.md) and a tried example with Vault Agent as a sidecar: Kubernetes
  authentication, the token in a volume in memory, file permissions, the CA certificate and recovery after failures (#145).
- **Quick start:** the code compiles as written, and the README says that a key and a token in Vault come first (#155).
- **Vault:** tested with HashiCorp Vault 2.2.3 (#156).

## [0.1.0-preview.5] - 2026-12-24

### Added

- **Strict TLS, experimental:** the package `Levante.Keyshift.Vault.StrictTls` is released. It requires the hybrid group
  `X25519MLKEM768` for one Transit provider and refuses the connection otherwise. Install it in the same version as
  `Levante.Keyshift.Vault`. It is the only package that depends on `BouncyCastle.Cryptography`. On macOS a certificate of a private
  CA can be refused with the default revocation check. The limits and the verified platforms:
  [vault.md](docs/operations/vault.md#requiring-the-group-for-one-provider) (#58, ADR-017).

### CI and infrastructure

- **CI:** the tests of the strict TLS package also run on Linux arm64 and macOS x64, and cover OCSP, keys on P-384
  and P-521, IPv6 and internationalised names (#60).
- **CI:** the load of strict TLS is compared with the usual TLS on the same runner, and the check fails above the limits (#60).
- **CI:** the macOS tests start again by themselves when GitHub had no runner for them (#60).
- **CI:** on macOS strict TLS is checked against revoked certificates of public CAs (#60).
- **Supply chain:** tests and samples have lock files too, CI restores every project in locked mode, and the fuzzing image is
  pinned by digest (#121).

### Tests

- **Parsers:** property tests check that written envelopes and Transit responses are read back unchanged, and AFL++ searches for
  bad inputs every week (#120).

### Documentation

- **Sample:** it installs `0.1.0-preview.4` (#116).
- **Security policy:** a direct link to the private report form, the response times and the disclosure process (#119).
- **README:** the OpenSSF Best Practices badge, passing level (#122).
- **README:** the OpenSSF Scorecard badge shows the score again, and its link opens the report (#131).

## [0.1.0-preview.4] - 2026-12-24

### Changed

- **Packages:** nuget.org shows the project icon, and the neutral language of the assemblies is `en` (#103).

### CI and infrastructure

- **Security:** CodeQL also analyzes the GitHub Actions workflows, and OpenSSF Scorecard publishes its rating of the
  repository on every merge and weekly (#103).
- **Release:** a `v*` tag publishes the packages as soon as all checks pass, without a separate approval (#98).
- **Release:** the signed build provenance of the packages is attached to the GitHub Release as an `.intoto.jsonl` file (#110).
- **CI:** a PR is tested on Windows and macOS only when it changes files that can affect them (#105).

### Documentation

- **Sample and landing page:** the sample installs `0.1.0-preview.3`, and the two-cipher mode is no longer marked "soon" (#96).
- **Landing page:** the cipher names in the two layers picture are shown in full on phones and tablets (#109).
- **Contributing:** questions are asked in issues with a question form, Discussions is turned off (#100).
- **Contributing:** a pull request is merged only after the CodeQL analysis passes (#100).

## [0.1.0-preview.3] - 2026-12-23

### Added

- **Second cipher:** `AlgorithmId` 2 of a route encrypts the data with ChaCha20-Poly1305. With a `chacha20-poly1305` key in the
  second KMS, a record encrypted twice stays sealed even if AES is broken: [guide](docs/operations/two-ciphers.md). The default
  is still AES-256-GCM, and existing records do not change. **Update every instance before the first write with algorithm 2:** older
  versions do not read it. Where the platform has no working ChaCha20-Poly1305, for example with OpenSSL in FIPS mode, an
  application with such a route does not start (`LKS5216`) (#90).
- **Migration:** if the write route has another `AlgorithmId`, `MigrateAsync` and `MigrateBatchAsync` encrypt the data again with a
  new data key and return `Reencrypted`. Save such a result like `Rewrapped` (#90).
- **Vault:** the `keyshift.vault.tls.info` metric shows the TLS mode of each provider and, when it is known, the key exchange
  group (#59).
- **Strict TLS, experimental and not released:** `Levante.Keyshift.Vault.StrictTls` requires the hybrid group `X25519MLKEM768` for
  one Transit provider and refuses the connection otherwise. It is the only package that depends on `BouncyCastle.Cryptography`.
  How it differs from the usual TLS and where it is verified is described in
  [vault.md](docs/operations/vault.md#requiring-the-group-for-one-provider) (#59, #60, ADR-017).

### Documentation

- **Landing page:** the number of KMS calls for a long list is given with and without batches (#87).

## [0.1.0-preview.2] - 2026-12-23

### Added

- **Vault:** the `keyshift.vault.reloads` metric shows whether a replaced client certificate or token was picked up. Before, a
  failed reload was invisible until the old one expired. An alert is described in
  [telemetry.md](docs/reference/telemetry.md) (#54).
- **Vault:** the SDK span has the `request_id` of each successful KMS response, so an operation can be found in the audit log
  of Vault or OpenBao. This does not replace an access log in the application (#65).
- **Batches:** `IEnvelopeEncryptor.DecryptBatchAsync` and `IEnvelopeMigrator.MigrateBatchAsync` process up to 128 records with one KMS
  request per step instead of one per record. The result is reported for each record, so check `Error`: a failed record does not
  throw. Single operations do not change. The Transit adapter supports batches, your own one can through
  `IBatchKeyWrappingProvider`; without it the calls are made one by one. The new `keyshift.batch.records` metric counts records
  with their outcome. If you wrap `IEnvelopeEncryptor` or `IEnvelopeMigrator` in your own class, forward the new methods: until
  then they fail with `LKS5105` (#61, ADR-018).
- **Testing:** `KeyWrappingProviderContract.VerifyAllAsync` also checks batches, if the adapter declares
  `ProviderCapabilities.Batch`, and `IKeyRouteValidator`, if it is implemented. An adapter that declares `Batch` without
  `IBatchKeyWrappingProvider` now fails: implement the interface or remove the capability. `InMemoryKeyWrappingProvider` supports
  both (#49, #61).

### Changed

- **Breaking, policy routes:** a route with a key that the provider does not have is now a policy error, `LKS5219`. On reload
  the previous policy stays, at startup the host stops. Before upgrading, check `Read` too: remove a stale route or return
  its key to `Keys`. The KMS is not called. Your own adapter can take part through the new `IKeyRouteValidator` interface
  (#49, ADR-016).
- **Breaking, Vault:** two templates in `Keys` that can match the same name are now a startup error, `LKS5420`. Before, the
  first one in the list was used, so reordering the list changed the key. Before upgrading, find out which entry existing
  records use: it is the one that came first when they were written. Keep it, and move the records of the other entry to a new
  `KeyId`. An exact name next to a template is still allowed and takes priority (#51).
- **Breaking, metrics:** `keyshift.vault.retries` has a new `reason` attribute: `backoff` or `token_refresh`. The sum of the
  counter now includes repeats after a token refresh. To keep the old meaning in alerts, filter by `reason="backoff"` (#55).

### Fixed

- **Vault:** `Retry-After` with a date is no longer ignored. The SDK waits until that time, and if the wait does not fit into
  `OperationTimeout`, the operation fails at once without more requests (#52).

### Documentation

- **Existing data:** a guide to encrypting plaintext that is already in the storage, with a check and a way back for each step
  before the deletion. The SQL and the job are tested on PostgreSQL (#66).
- **Website:** [dargan.org/levante-keyshift](https://dargan.org/levante-keyshift/) with an overview, the documentation in
  English and Russian, search and the API reference. The packages link to it as the project page (#42, #46, #48).
- **Landing page:** live diagrams show how a record is encrypted, where keys live, how services reach them, what a second
  layer gives and how to prepare for quantum computers (#72). The provider switch example keeps old records readable
  (#77). The page says when the package is useful, what it costs and how it differs from known solutions, starts with a demo, and opens
  in the browser language (#81).
- **Search:** website pages tell search engines their description, address and language version, and the package
  descriptions and tags name HashiCorp Vault, AES-GCM and key rotation (#69).
- **Samples:** `Samples.PackageDemo` uses the packages from nuget.org and runs without Docker (#43).
- **Migration:** both routes stay in `Read` until the old one is retired. The rollback steps are described, and what to do
  if migrated records fail with `PolicyViolation` (#50).
- **Migration:** how to tell that it is finished, for another route and for key rotation. The `route="read"` metric is only an
  additional signal (#56).
- **README:** the KMS and the key change through configuration. The algorithm does not: V1 has only AES-256-GCM (#53).
- **Post-quantum:** what protects each layer today and who is responsible for it, which platforms agree on `X25519MLKEM768` with
  the KMS, and how to require it on Linux (#57).
- **Performance:** the published numbers are for .NET 10 and .NET 11, over TLS, with raw results and the commands to repeat them (#62).
- **Performance:** a comparison of batches with single calls, for reading many records and for moving them to another KMS (#61).

### Tests

- **TLS:** CI checks which key exchange group the Transit adapter agrees on, on `net10.0` and `net11.0` with OpenSSL 3.5 (#57).
- **Memory:** CI fails when an operation of the core allocates more than its limit, on both frameworks (#62).

### CI and infrastructure

- **Website:** a change that touches only the website skips the code checks, the site build and the secret scan remain (#79).

## [0.1.0-preview.1] - 2026-12-22

### Added

- **Platforms:** the packages target `net10.0` and `net11.0`. For `net11.0` the `Microsoft.Extensions.*` dependencies
  come from the 11.0.x line, and `Options`, `DependencyInjection.Abstractions` and `Logging.Abstractions` are not
  referenced: in .NET 11 they are part of the platform (#11).
- **Format:** Wire v1 with the `4B 53 01 00` prefix, strict parsing and key commitment.
- **Encryption:** `IEnvelopeEncryptor` and `IEnvelopeMigrator`, policies by `purpose`, atomic policy switch.
- **Vault:** Transit adapter for HashiCorp Vault and OpenBao.
- **Vault:** client certificate for mTLS, `ClientCertificateFile` and `ClientCertificateKeyFile`. The files are picked up again
  after a change without a restart (#9).
- **Testing:** preview package with test KMSs and adapter contract tests.

### Changed

- **Messages:** exception and log messages, metric descriptions and XML docs are in English. `LKS####` codes and metric
  names are unchanged (#22).
- **Samples:** the Aspire stand runs Vault and OpenBao with TLS from a temporary CA and a Vault Agent next to each
  server. The demo connects over `https` with `CaCertificateFile`, without `AllowInsecureHttp` (#1).

### Fixed

- **Migration:** the new wrapped key is unwrapped and compared with the record before the result is returned. Before, a
  faulty KMS or adapter could replace a readable record with an unreadable one. The migration role needs `decrypt` on the
  new key (#34).
- **Policies:** a `KeyId` that starts with `{tenant}` is rejected at startup with `LKS5215`. Before, with a third-party
  provider, data of tenants whose id starts with a digit was encrypted but could not be read (#32).
- **Policies:** a configuration change made while the policy is loaded at startup is no longer lost (#32).
- **Vault:** a Transit response with invalid UTF-8 or a lone surrogate gives the usual `KeyProviderException` with
  `ProviderRejected`. Before, the adapter let `InvalidOperationException` out, and part of the data key could stay on the
  stack uncleared. Found by fuzzing (#6).

### Security

- **Vault:** revocation of the server certificate is checked by default. If the status is unknown, the connection is
  refused. For a CA without CRL and OCSP set `CertificateRevocationMode` to `NoCheck` (#7).
- **Vault:** issuer certificates are no longer downloaded from the address in the server certificate. Whoever intercepted
  the connection could make the application host send an HTTP request to an address of their choice (#7).

### Documentation

- **Decisions:** ADRs 001–008 are accepted (#6). ADR-015 explains why the Vault token stays a string (#8).
- **Security:** [threat model](docs/architecture/threat-model.md) by STRIDE with residual risks, and
  [materials for an auditor](docs/development/audit.md) (#6).
- **Languages:** documentation is in English with a Russian copy next to it in `*.ru.md` files. The changelog is kept in
  both languages, the GitHub Release text is in English (#20).
- **Release:** release procedure, workflow checks and one-time nuget.org and GitHub setup —
  [docs/development/release.md](docs/development/release.md) (#4).
- **Contributing:** code of conduct, issue and PR templates, CODEOWNERS. Questions go to Discussions, vulnerabilities
  to private reports (#14).
- **Vault:** Vault Agent example with AppRole, sections on TLS and namespaces (#1).

### Build

- **Dependencies:** `Microsoft.SourceLink.GitHub` 11.0.101 and SDK 11.0.101 in `global.json`, matching the lock files
  (#27).
- **SDK:** built with the .NET 11 SDK. Fast tests and package tests run on both TFMs (#11).
- **Versions:** MinVer computes the package version from the `vX.Y.Z[-prerelease]` tag. Between tags the build is
  `X.Y.Z-alpha.0.<height>` (#4).
- **Packages:** package validation on every `dotnet pack`. CycloneDX SBOM for each package (`build/sbom.sh`) (#4).

### CI and infrastructure

- **Languages:** workflows, CI check names and build scripts are in English (#22).
- **Supply chain:** actions are pinned by SHA, the gitleaks image by digest, permissions are granted only per job.
  Dependabot proposes grouped NuGet and actions updates weekly, CodeQL checks the package code on PRs and weekly (#3).
- **Release:** the `release.yml` workflow runs on a tag: gates (tag on `main`, CHANGELOG section, empty
  `PublicAPI.Unshipped` for a stable version), the full test suite, build provenance attestation, publishing to
  nuget.org via Trusted Publishing after owner approval, a GitHub Release with the text from the CHANGELOG (#4).
- **Repository:** `main` changes only through a PR with all CI checks and a rebase merge. `v*` tags are created only by
  the administrator and cannot be moved or deleted (#4).
- **CI:** SBOM in the artifacts of every run, full git history for MinVer (#4).

### Tests

- **Migration:** checked on PostgreSQL transactions and with the source KMS container stopped halfway (#10).
- **Mutations:** Stryker.NET checks the tests of the format, cryptography and policies. CI fails when the score is below
  90% (#6).
- **Fuzzing:** AFL++ targets for the envelope and Transit responses, compared with the reference protobuf and JSON
  parsers — [tests/Tests.Fuzzing](tests/Tests.Fuzzing/README.md) (#6).
- **Integration:** all checks against real Vault and OpenBao run over TLS. Rejection is verified without a CA, with a
  foreign CA, with an expired certificate, with a certificate for another name, and with `https` to an HTTP port (#1).
- **Integration:** the SDK works with a real Vault Agent token and keeps reading after an expired token is replaced (#1).
- **Leaks:** `LeakTests` no longer fails occasionally with "Collection was modified": checks run on a snapshot of
  events (#1).
- **Integration:** `X-Vault-Namespace` on OpenBao: key in a namespace, rejection without a namespace, nested
  namespace (#1).
