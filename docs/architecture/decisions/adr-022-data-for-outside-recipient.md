[Русский](adr-022-data-for-outside-recipient.ru.md) | **English**

# ADR-022. Data for a recipient outside the KMS

Status: accepted, [#161](https://github.com/gardasar-code/levante-keyshift/issues/161).

## Context

A partner without access to our KMS needs a part of the data. [ADR-020](adr-020-archive-for-recipient.md) says to encrypt such an
export with a complete tool, but does not say how to do it safely. On 26 December 2026 the owner accepted data exchange as a
direction of the project.

ADR-020 is revisited only when both of its conditions are true. Checked on 27 December 2026:

1. **An archive for which exporting is not enough: no.** Nobody has described one. A partner who receives an export needs the data,
   not our records encrypted separately.
2. **A standard hybrid scheme in .NET or a maintained library: not yet.** There are parts of it, but none is ready:
   - `EnvelopedCms` in .NET 11 supports [ML-KEM without a hybrid](https://www.rfc-editor.org/rfc/rfc9936.html), and
     [not on Windows](https://github.com/dotnet/core/blob/main/release-notes/11.0/preview/rc2/libraries.md). On macOS .NET has no
     ML-KEM. The method for hybrid keys exists, but in 11.0.1 it always throws `PlatformNotSupportedException`;
   - the hybrid for CMS is approved, but
     [not published as an RFC](https://datatracker.ietf.org/doc/draft-ietf-lamps-cms-composite-kem/). Its support is
     merged [for .NET 12](https://github.com/dotnet/runtime/pull/134449) and
     [for an update of .NET 11](https://github.com/dotnet/runtime/pull/138327), but not released yet;
   - post-quantum HPKE is [still a draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/). `Hpke` in .NET 11 is experimental and
     supports only classical keys;
   - hybrid OpenPGP became a standard in June 2026, [RFC 9980](https://www.rfc-editor.org/rfc/rfc9980.html). The .NET library we found
     with it, [OneCrypto](https://github.com/recursive-ai-oss/onecrypto-csharp), also supports `age` with
     hybrid keys and has stable versions. Its OpenPGP files [passed our check](#check-of-openpgp). But it is two months old, has one
     author and has had no independent audit;
   - [AgeSharp](https://github.com/pscheid92/AgeSharp) reads and writes `age` with hybrid keys. Only previews are published, its
     constructions have not been audited, and `age` is not an IETF standard.

So the decision of ADR-020 stays: no recipients with public keys in the KMS port or in Wire v1.

## Decision

1. An export for a partner is one file in the format of another project. Keyshift does not define a format for exchange.
2. The recommended format is [age](https://c2sp.org/age) with hybrid recipients `age1pq1` (ML-KEM-768 and X25519). The file is made by
   the original `age` of a pinned version, 1.3.0 or newer. Classical recipients are not used.
3. The project gives a guide and a sample, not a package ([#162](https://github.com/gardasar-code/levante-keyshift/issues/162)). The
   sample decrypts records one by one and passes them to `age` through stdin, so the plaintext is not written to disk.
4. If the partner has their own Vault or OpenBao, ordinary migration remains the first choice.
5. A package is considered only when all of this is true:
   - somebody describes a case where running a separate program is impossible;
   - a library has a stable version, a suitable licence, maintenance and an independent audit, and supports a hybrid scheme;
   - its files are opened by the original tool of that format, and the other way round, on every system we support;
   - it is a separate package: the core and the Vault adapter get no new dependencies.

The public API, Wire v1 and the dependencies do not change.

## Check of OpenPGP

Question of [#163](https://github.com/gardasar-code/levante-keyshift/issues/163): can a .NET application write an OpenPGP file by RFC 9980
that a partner opens with a named tool? **Yes, with OneCrypto 1.2.0.** `BouncyCastle.Cryptography` 2.7.0 and 2.8.0-beta.349 cannot.

Checked on 27 December 2026 with published packages on .NET 10 and 11, only on Linux arm64. The decrypted bytes were compared, not the exit
codes. The keys were the samples A.1–A.4 of the RFC and new keys of OneCrypto and rPGP, with ML-KEM-768+X25519 (algorithm 35) and
ML-KEM-1024+X448 (algorithm 36).

| Program | Opens files of OneCrypto | OneCrypto opens its files |
|---|---|---|
| Sequoia `sq` 1.5.1, built with OpenSSL | yes | yes |
| rPGP 0.23.1 (`rsop`, built with `pqc`) | yes | yes |
| GopenPGP 3.5.2 (`gosop`) | yes | yes |
| GnuPG 2.5.25 with `--allow-9980` | only if the primary key is Ed25519, not ML-DSA | not if it used ML-KEM: such a file breaks RFC 9580 |
| GnuPG 2.5.25 without the option, GnuPG 2.4.9 | no | not checked |

- A changed byte, a truncated file, a foreign key, and an expired, revoked or broken certificate give an error. After a changed byte or a
  truncated file a part of the data is already written, as with `age`.
- Sequoia, rPGP and GopenPGP confirmed a signature of OneCrypto, and OneCrypto confirmed one of rPGP. A signature of somebody else does not
  stop decryption: the application has to check the result itself.
- **By default OneCrypto also encrypts for a classical key**, alone or next to a hybrid one, and the classical key then opens the file. With
  `PostQuantumMode.PostQuantumOnly` it refuses.
- 1 GiB was encrypted and decrypted in a container with 256 MiB of memory.

Not checked: Windows, macOS, Linux x64, RNP and OpenPGP.js.

The decision does not change. The check answers the question about the format, but point 5 also needs an independent audit and a case where
a separate program cannot be used.

## Alternatives

| Option | Why not |
|---|---|
| CMS with ML-KEM from .NET 11 | Not hybrid in released versions, not on Windows and macOS. `EnvelopedCms` keeps the whole export in memory and does not detect a changed file: in our check one changed bit gave other data without an error |
| OpenPGP with RFC 9980 | A standard, and .NET can write it, see [the check](#check-of-openpgp). But the only library we found has had no audit, and released GnuPG does not open such files by default. The guide may name OpenPGP for a partner who already uses it, without a promise of post-quantum protection |
| A package on AgeSharp now | A dependency on previews of a library with one author, for a task that a separate program solves |
| Our own format on `Hpke` or ML-KEM | Our own cryptographic protocol, and the partner would need our software |
| Recipients with public keys in Keyshift | Rejected in ADR-020, its conditions are not met |

## Consequences and revisit condition

The application sees the plaintext of the whole export, and the binding of each record to its tenant and object ends there. `age` does
not say who made the file, does not limit its lifetime and cannot revoke it. The sender must be confirmed with a signature or an
authenticated channel. The partner's key must be checked through another channel before the first export.

`age` becomes one more program to install, pin and update. The guide has to keep up with its versions.

Revisit when both conditions of ADR-020 are true, or when all conditions of point 5 are. Check the second condition again when
an update of .NET 11 or .NET 12 with the hybrid for CMS is released, when that hybrid becomes an RFC, or when OneCrypto or AgeSharp gets an
independent audit.
