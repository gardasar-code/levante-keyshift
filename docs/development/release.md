[Русский](release.ru.md) | **English**

# Release

Packages are published to nuget.org from GitHub Actions on a tag. Packages are never published manually.

## Versions

The version is computed by [MinVer](https://github.com/adamralph/minver) from git tags; it is not stored in files. All
packages are released with the same version.

| State | Version |
|---|---|
| Tag `v0.1.0-preview.1` on the commit | `0.1.0-preview.1` |
| Tag `v0.1.0` on the commit | `0.1.0` |
| Three commits after `v0.1.0-preview.1` | `0.1.0-preview.1.3` |
| Five commits after `v0.1.0` | `0.1.1-alpha.0.5` |
| No tags yet | `0.1.0-alpha.0.<height>` |

Intermediate builds remain CI run artifacts and do not reach nuget.org. The format version (`format_version`) and KMS
key versions do not depend on the package version.

## Release procedure

1. A release PR into `main`:
   - the "Unreleased" section in [CHANGELOG.md](../../CHANGELOG.md) and [CHANGELOG.ru.md](../../CHANGELOG.ru.md) is closed with a version and date: `## [0.1.0] - 2027-01-15`;
   - for a stable version, the API is moved from `PublicAPI.Unshipped.txt` to `PublicAPI.Shipped.txt` in all packages;
   - `ghcr.io/gitleaks/gitleaks` in [`ci.yml`](../../.github/workflows/ci.yml) is updated to the latest release, the tag together
     with the digest: Dependabot does not see an image in a `run` command.

   The changelog section of a stable version is for those who skipped the release candidates: it repeats all their "Breaking" entries and
   the main changes. The GitHub Release shows only the section of its own version.
2. After the merge, the owner tags the `main` commit and pushes the tag:

   ```bash
   git fetch origin &&
     git switch --detach origin/main &&
     git tag v0.1.0-preview.1 origin/main &&
     build/release-check.sh v0.1.0-preview.1 &&
     git push origin v0.1.0-preview.1
   ```

   This is one command: if the check fails, nothing is pushed. A pushed tag cannot be moved or
   deleted, so a mistake costs a version number. Before running the command again, delete the local tag:
   `git tag -d v0.1.0-preview.1`.

3. The [`Release`](../../.github/workflows/release.yml) workflow verifies and builds the packages and, if every
   check passes, publishes them at once. There is no approval step, and a published version cannot be replaced, so do a dry
   run on `main` before the tag.
4. After publication a GitHub Release is created: the text comes from the section of the English CHANGELOG; the assets are the
   packages, symbols, SBOM and provenance. A version with a suffix is marked as a pre-release.
5. When nuget.org has indexed the packages, `KeyshiftVersion` in `samples/Samples.PackageDemo` and
   `samples/Samples.PackageTrial` is set to the new version in a separate PR together with their lock files (`dotnet restore <project>`):
   CI installs the packages and runs both samples, the second one with real servers. The same PR sets `PackageValidationBaselineVersion` in `src/Directory.Build.props` to that version and deletes the
   `CompatibilitySuppressions.xml` files. After the first stable version it also removes `--prerelease` from both landing pages: the website is
   published right after a merge, so earlier the commands would not work yet.

A manual workflow run (`Run workflow`) is a dry-run release: the same checks and build, without attestation,
publication or GitHub Release, on a tag too. If the release of a tag failed for an outside reason, rerun the failed jobs of that run:
`gh run rerun <run id> --failed`.

## Compatibility

`dotnet pack` compares every package with the version on nuget.org set in `PackageValidationBaselineVersion` and fails on an
incompatible change of the public API. If the change is intended, run
`dotnet pack src/<project> -c Release -p:ApiCompatGenerateSuppressionFile=true`, commit the `CompatibilitySuppressions.xml` it writes
and mark the CHANGELOG entry "Breaking:".

`Levante.Keyshift` and `Levante.Keyshift.Testing` depend on the exact version of `Levante.Keyshift.Abstractions`, and
`Levante.Keyshift.Vault.StrictTls` on the exact version of `Levante.Keyshift.Vault`: they use internal members, which this check does
not cover. A project reference to a package whose internals are used is marked with `ExactVersion="true"`.

## What the workflow checks

| Step | Fails if |
|---|---|
| `build/release-check.sh` | The tag is not `vX.Y.Z[-prerelease]`; the commit is not in `main` history; the working copy is not exactly the tag; `CHANGELOG.md` or `CHANGELOG.ru.md` has no section for the version or it is empty; a stable version has a non-empty `PublicAPI.Unshipped.txt` or still asks for `--prerelease` in the README |
| Build, format, fast tests | A warning, a format error or a failed test |
| Integration | A test on Vault or OpenBao failed |
| `dotnet pack` | The package name does not match the tag; package validation found an incompatibility |
| Package tests | The packages do not install into a clean project from a local feed |

## Provenance and composition

- **SBOM.** `build/sbom.sh` creates CycloneDX JSON for each package. The tool is pinned in
  [`dotnet-tools.json`](../../dotnet-tools.json). An SBOM is also included in the artifacts of every CI run.
- **Attestation.** `actions/attest-build-provenance` signs the provenance of `.nupkg` and `.snupkg` via Sigstore.
  Verification: `gh attestation verify Levante.Keyshift.0.1.0.nupkg --repo gardasar-code/levante-keyshift`.
  The same provenance is attached to the GitHub Release as one file for all packages, `Levante.Keyshift.<version>.intoto.jsonl`.
  To verify against the downloaded file, add `--bundle Levante.Keyshift.0.1.0.intoto.jsonl`.
- **Signature.** nuget.org adds a repository signature to every package. There is no author signature.

## Bouncy Castle

Only the experimental `Levante.Keyshift.Vault.StrictTls` depends on `BouncyCastle.Cryptography`: MIT licence, no dependencies of its own.

How to update the library:

1. NuGetAudit fails the build when a vulnerability is published, and Dependabot opens a separate PR for each new version. A fix
   of TLS, X.509, ML-KEM or X25519 is merged first and needs a release of our own at once.
2. Read the [release notes](https://www.bouncycastle.org/download/bouncy-castle-c/#release-notes), first of all about TLS. Take
   only stable versions.
3. Change the version in `Directory.Packages.props` and run `dotnet restore`: the lock files change too.
4. Run the tests of the package and `tests/Tests.Unit.Vault/tls-groups.sh`. They check what the client offers, the refusals and
   the connection to OpenSSL.

## EF Core

`Levante.Keyshift.EntityFrameworkCore` follows the version of EF Core for each platform, like `Microsoft.Extensions.*`. `Npgsql` in
`Directory.Packages.props` must match its provider for EF Core, `dotnet-ef` in `dotnet-tools.json` the newest EF Core. After the first release of
the package, delete the empty `PackageValidationBaselineVersion` from its project.

## Publishing without keys

nuget.org accepts packages via Trusted Publishing: `NuGet/login` exchanges the run's OIDC token for a key that lives
for about an hour. There are no long-lived API keys in secrets.

Already configured in GitHub: the `nuget` environment with deployment only from `v*` tags and without required approval,
the `NUGET_USER` variable with the nuget.org profile name, rules for `main` and `v*` tags (see [CONTRIBUTING.md](../../CONTRIBUTING.md#branches-and-pull-requests)).

Already configured on nuget.org: the Trusted Publishing policy with repository owner `gardasar-code`, repository `levante-keyshift`, workflow
`release.yml`, environment `nuget`.

Requested from nuget.org, not granted yet: reservation of the `Levante.Keyshift` prefix (ID prefix reservation), so that other people's
packages cannot pass as ours.
