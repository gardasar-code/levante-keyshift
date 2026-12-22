[Русский](README.ru.md) | **English**

# Design

| Document | Purpose |
|---|---|
| [brief.md](brief.md) | Agreed implementation brief. In effect |
| [original/](original/README.md) | Original design set 0.1 (Russian source material). Kept for history, **not in effect** where it differs from `brief.md` and ADRs 009–014 |
| [Decisions](../architecture/decisions/README.md) | ADRs 001–014 |
| [Contracts](../../contracts/README.md) | Public API and the Wire v1 schema |

Main differences from the original set: exceptions instead of `Result<T>`, routes by `purpose` instead of
`ActivePolicy`, a 4-byte prefix and `key_commitment` in the format, migration inside the core, Russian as the
documentation language.
