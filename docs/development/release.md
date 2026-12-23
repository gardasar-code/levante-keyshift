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
   - after the first stable release, `PackageValidationBaselineVersion` in `src/Directory.Build.props` is set to the
     latest published stable version.
2. After the merge, the owner tags the `main` commit and pushes the tag:

   ```bash
   git tag v0.1.0-preview.1 origin/main
   git push origin v0.1.0-preview.1
   ```

3. The [`Release`](../../.github/workflows/release.yml) workflow verifies and builds the packages, then waits
   for approval in the `nuget` environment. The owner approves publication on the run page.
4. After publication a GitHub Release is created: the text comes from the section of the English CHANGELOG; the assets are the
   packages, symbols and SBOM. A version with a suffix is marked as a pre-release.
5. When nuget.org has indexed the packages, `KeyshiftVersion` in `samples/Samples.PackageDemo` is set to the new version in a
   separate PR: CI installs the packages and runs the sample.

A manual workflow run (`Run workflow`) is a dry-run release: the same checks and build, without attestation,
publication or GitHub Release.

## What the workflow checks

| Step | Fails if |
|---|---|
| `build/release-check.sh` | The tag is not `vX.Y.Z[-prerelease]`; the commit is not in `main` history; `CHANGELOG.md` or `CHANGELOG.ru.md` has no section for the version; a stable version has a non-empty `PublicAPI.Unshipped.txt` |
| Build, format, fast tests | A warning, a format error or a failed test |
| Integration | A test on Vault or OpenBao failed |
| `dotnet pack` | The package name does not match the tag; package validation found an incompatibility |
| Package tests | The packages do not install into a clean project from a local feed |

## Provenance and composition

- **SBOM.** `build/sbom.sh` creates CycloneDX JSON for each package. The tool is pinned in
  [`dotnet-tools.json`](../../dotnet-tools.json). An SBOM is also included in the artifacts of every CI run.
- **Attestation.** `actions/attest-build-provenance` signs the provenance of `.nupkg` and `.snupkg` via Sigstore.
  Verification: `gh attestation verify Levante.Keyshift.0.1.0.nupkg --repo gardasar-code/levante-keyshift`.
- **Signature.** nuget.org adds a repository signature to every package. There is no author signature.

## Publishing without keys

nuget.org accepts packages via Trusted Publishing: `NuGet/login` exchanges the run's OIDC token for a key that lives
for about an hour. There are no long-lived API keys in secrets.

Already configured in GitHub: the `nuget` environment with required owner approval and deployment only from `v*` tags,
the `NUGET_USER` variable with the nuget.org profile name, rules for `main` and `v*` tags (see [CONTRIBUTING.md](../../CONTRIBUTING.md#branches-and-pull-requests)).

Remaining for the owner to configure:

1. On nuget.org: **Trusted Publishing → Add policy**, repository owner `gardasar-code`, repository
   `levante-keyshift`, workflow `release.yml`, environment `nuget`.
2. On nuget.org: reservation of the `Levante.Keyshift` prefix (ID prefix reservation), so that other people's packages
   cannot pass as ours.
