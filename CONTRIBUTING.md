[Русский](CONTRIBUTING.ru.md) | **English**

# Contributing

You need the .NET 11 SDK and the .NET 10 runtime (tests run on both TFMs), and for integration tests Docker and the
[Aspire CLI](https://aspire.dev/get-started/install-cli/).

```bash
dotnet restore Levante.Keyshift.slnx
dotnet build Levante.Keyshift.slnx -c Release
dotnet test --solution Levante.Keyshift.Tests.slnf -c Release   # fast, no Docker
dotnet test --project tests/Tests.Aspire -c Release             # Vault and OpenBao in containers
dotnet tool restore
dotnet test --project tests/Tests.EntityFrameworkCore -c Release  # EF Core 10 and 11 with PostgreSQL in a container
tests/Tests.Unit.Vault/tls-groups.sh                            # TLS key exchange group and strict TLS, in containers
tests/Tests.Aot/native-aot.sh                                   # Native AOT with Vault and OpenBao; needs OpenSSL 3 and clang or Xcode tools
dotnet pack Levante.Keyshift.slnx -c Release -o artifacts
build/sbom.sh artifacts                                         # CycloneDX SBOM for the packages
dotnet test --project tests/Tests.Package -c Release            # install from artifacts
```

## Rules

- Identifiers are in English. Documentation is in English with a Russian copy next to it in a `*.ru.md` file; a change
  goes into both files. Code comments, XML docs, exception and log messages, CI and
  commits are in English.
- Warnings are errors. Run `dotnet format Levante.Keyshift.slnx` before committing.
- Dependency versions are set only in `Directory.Packages.props`. The version of the packages themselves is computed
  by MinVer from the tag and is not stored in files. Releasing: [docs/development/release.md](docs/development/release.md).
- After a change of dependencies run `dotnet restore Levante.Keyshift.slnx` and commit the changed `packages.lock.json` files:
  CI restores in locked mode and fails when they do not match.
- A public API change is recorded in `PublicAPI.Unshipped.txt`.
- Changing Wire v1 or the AAD is forbidden: it needs a new format version and an ADR.
- A new provider must pass `KeyWrappingProviderContract` from `Levante.Keyshift.Testing`.
- Packages and their tests target `net10.0` and `net11.0`. A single TFM (`net10.0`) is used only by the samples with their
  tests, the Aspire stand and the package tests; the latter check installation on both TFMs themselves. No `#if`
  by platform in the code: the API is the same on both TFMs and described by the same `PublicAPI.*.txt`.
- Tests: xUnit v3, names `Should_X_When_Y`, a separate project per package and kind of test.
- Keys and tokens in tests are created for the duration of the run. The exception is the public keys in `tests/vectors`.

## Website

[dargan.org/levante-keyshift](https://dargan.org/levante-keyshift/) is built from `site/` (landing pages, menu, theme), `docs/`
and the XML docs of the packages. A merge to `main` publishes it.

```bash
build/site.sh                                    # needs Python 3, the result is in site/_site
python3 -m http.server --directory site/_site    # http://localhost:8000
```

- A new document is added to the menu in both languages: `site/docs/toc.yml` and `site/ru/docs/toc.yml`.
- The landing pages `site/index.html` and `site/ru/index.html` repeat the quick start and the limits. When these change in
  the README or `docs/`, change both pages.
- Texts of the landing pages that change on a press are in `site/assets/landing.en.js` and `site/assets/landing.ru.js`, the scenes are in
  `site/assets/scenes.js`. Colors and sizes are the tokens at the top of `site/assets/landing.css`. The documentation theme in
  `site/template/public` repeats the colors.
- A broken link or anchor fails the build.

## Branches and pull requests

- A task is a GitHub issue. Branch from `main`: `feature/<issue number>-<short>`, for example `feature/4-release`.
- `build/check-scope.sh` picks the checks by the changed files. The website, the changelog and the issue and PR templates skip
  the code checks. Documentation, samples and workflows other than `ci.yml` are checked on Ubuntu only. Everything else, including
  the code of `Samples.CustomAdapter`, is also tested on Windows and macOS.
- GitHub often has no free macOS runner and cancels the required `Fast tests (macos-latest)` after about 15 minutes in the queue.
  The workflow `Rerun macOS tests` starts them again, up to three times. After that start them by hand:
  `gh run rerun <run id> --failed`.
- Changes reach `main` only through a PR. All required CI checks, CodeQL included, must pass, the branch must be up to date with `main`, and
  PR conversations must be resolved. Direct push, force push and deleting `main` are forbidden for everyone, the
  administrator included.
- Rebase merge only: PR commits land on `main` as they are, the history is linear. So every commit is a complete step
  with a subject `type: what was done` (`feat`, `fix`, `test`, `docs`, `build`, `ci`) and no body. The branch is
  deleted after the merge.
- A PR is linked to its issue with `Closes #N` in the description.
- `v*` tags are created only by the administrator and cannot be moved or deleted. A tag publishes the
  packages to nuget.org as soon as the checks pass, without a separate approval ([docs/development/release.md](docs/development/release.md)).

## Changelog

[`CHANGELOG.md`](CHANGELOG.md) (English) and [`CHANGELOG.ru.md`](CHANGELOG.ru.md) are kept per release. Every entry
goes into both files.

- The PR author adds an entry to the "Unreleased" section in the same PR. On release the section is closed with the
  version and date in both files: `## [0.1.0-preview.1] - 2026-12-31`. The GitHub Release text is taken from the
  English file.
- An entry describes the result for a package user or operator, not a list of files:
  `**Area:** what changed (#issue number)`.
- Subsections: Added, Changed, Fixed, Performance, Security, Documentation, Build, CI and infrastructure, Tests (in the
  Russian file: Добавлено, Изменено, Исправлено, Производительность, Безопасность, Документация, Сборка,
  CI и инфраструктура, Тесты). Empty ones are omitted.
- A breaking change to the public API, format, metrics or behavior is marked **"Breaking:"** at the start of the entry
  and says what a consumer has to do.
- Reference documents describe only the current state. "Previously…, now…" and issue numbers belong here.
