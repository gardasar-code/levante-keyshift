Closes #

## What was done

## Checks

- [ ] `dotnet build Levante.Keyshift.slnx -c Release` with no warnings, `dotnet format --verify-no-changes`
- [ ] Fast tests; for adapter or stand changes also the `tests/Tests.Aspire` integration tests
- [ ] A separate `Should_X_When_Y` test for every new behavior
- [ ] Entry in `CHANGELOG.md` and `CHANGELOG.ru.md`, "Unreleased" section
- [ ] Documentation changed in both `*.md` and `*.ru.md`
- [ ] Public API change recorded in `PublicAPI.Unshipped.txt` and agreed
- [ ] Envelope format and AAD unchanged (otherwise a new format version and an ADR)
