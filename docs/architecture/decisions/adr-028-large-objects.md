[Русский](adr-028-large-objects.ru.md) | **English**

# ADR-028. Objects larger than 16 MiB

Status: accepted, [#152](https://github.com/gardasar-code/levante-keyshift/issues/152).

## Context

Wire v1 holds one object of up to 16 MiB, and the whole object is in memory. The question is whether Keyshift needs a format for larger
objects with bounded memory.

**The scenario.** An application keeps files of its tenants in S3-compatible storage or on a disk, and the rows about them in a
database: scans, contracts, call recordings, medical images, from 20 MiB to a few GiB. It wants the same policy, context binding and
migration as for its records. **This scenario is our assumption.** Checked on 27 December 2026: no issue of the project describes
such an application, and 0.1.0 has just been released.

Facts outside the project, checked on the same day:

- [AWS Encryption SDK for .NET](https://docs.aws.amazon.com/encryption-sdk/latest/developer-guide/faq.html) does not support streams,
  although its versions for other languages do. The Azure Blob client
  [encrypts in regions of 4 MiB](https://learn.microsoft.com/en-us/azure/storage/blobs/client-side-encryption), but only for that storage.
  Tink has no .NET version among its repositories;
- .NET has no streaming AEAD. A maintainer [answered](https://github.com/dotnet/runtime/issues/27348) that a standard protocol could be
  added, a custom one not;
- two small .NET ports of the Tink format have 1,373 and 494 downloads on nuget.org.

So there is a gap in .NET, but no proof that our users need it closed.

## Decision

**No-go for now: no new format and no streaming API.**

1. Objects above 16 MiB are cut into ordinary Wire v1 records with a manifest, [as below](#what-to-do-today). This needs no change of the
   SDK. The [guide](../../operations/large-objects.md) with a tested sample was added in
   [#209](https://github.com/gardasar-code/levante-keyshift/issues/209).
2. A file with no tenant or object to bind to, such as a database dump, is better encrypted with `age`.
3. The design of a format is [chosen and recorded here](#the-design-if-the-answer-becomes-go), so that the work does not start from
   zero. It is not a promise.

Three reasons, each of them enough to wait:

- nobody has described an object for which the parts are not enough;
- by [ADR-021](adr-021-compatibility.md) a reader of a new format stays in the code forever, and Wire v1 itself has had no independent
  audit yet;
- the construction that fits best is half a year old, and its specification has no tagged version yet.

## What to do today

One object is N parts and one manifest. All of them are ordinary records:

| Record | `Purpose` | `ResourceId` | Content |
|---|---|---|---|
| Manifest | `document-manifest` | `{object}` | A random `version` (GUID), the total length, the size of a part: the number of parts follows from them |
| Part `i` | `document-part` | `{object}/{version}/{i}` | The next bytes, for example 1 MiB |

- The writer creates a new `version` for every write, stores the parts, and the manifest last. The reader takes the number of parts only from the
  manifest and requires all of them.
- The place of a part is in its context, so a part that was moved, repeated or taken from an older version is refused. A missing part is found by
  the number in the manifest. Checked with 0.1.0: a moved part, a part of an older version and a part passed as a manifest are refused.
- An old manifest with its old parts is still valid, as an old record is (T5).
- The manifest is authenticated, not signed: whoever may `encrypt` with this KMS key can make another one, as with any record
  ([R1](../threat-model.md#residual-risks)). A signature would be a new format.
- Any range is read by decrypting only its parts.
- The price: one KMS call per part (a batch holds up to 32 MiB), every application writes this code itself, and **moving to another KMS or
  rotating the key rewrites all parts**, because the wrapped key is inside each of them. For 10,000 objects of 500 MiB that is about
  5 TB read and written again. With the format below it would be about 2 MB of headers.

## Comparison

| | Parts in Wire v1 | `age`, its key in a Keyshift record | New format |
|---|---|---|---|
| Change in Keyshift | None | None | Format, API, policy, permanent reader |
| Memory | Bounded by the part | Bounded, chunks of 64 KiB | Bounded, chunks of 16 KiB |
| Truncation, reordering, repetition | Found by the context and the manifest | Found by `age` | Found by the format |
| Bound to tenant and object | Each part | Only through its key | The whole object |
| KMS calls per object | One per part and one for the manifest | One | One |
| Change of the KMS | Rewrites all data | Rewrites one record | Rewrites the header |
| Range read | By parts | Not in the command line tool | By chunks |
| Other costs | The application writes the protocol | A separate program that receives a private key, or a .NET library: [AgeSharp](https://github.com/pscheid92/AgeSharp) has only previews | Our work and an audit |

For the second option the application creates an `age` identity for each object and encrypts it as a normal record. The recipient of this identity
must not be published: whoever knows it can make a valid file.

### Measurements

A throwaway prototype on 27 December 2026: a file of 512 MiB, Apple M5 Max, macOS 27.2.1, .NET 10.0.16 and 11.0.1, keys in memory instead of a
KMS, five passes with alternating frameworks, load average 11–14. Median, in brackets the smallest and the largest. Speed includes reading and
writing files, mostly from the page cache. Peak is the resident memory of the whole process; a plain copy of the file takes 43–46 MiB.

| Way | Time, ms, .NET 10 | Time, ms, .NET 11 | Peak, MiB, .NET 10 / 11 | KMS calls |
|---|---:|---:|---:|---:|
| Copy without encryption | 124 (111–204) | 106 (101–124) | 43 / 45 | 0 |
| The whole file in one AES-GCM call | 669 (482–698) | 291 (270–477) | 2,093 / 1,582 | — |
| Parts of 1 MiB, write | 219 (209–254) | 191 (189–254) | 60 / 59 | 513 |
| Parts of 1 MiB, read | 260 (250–275) | 262 (232–297) | 67 / 70 | 513 |
| Parts of 16 MiB, write | 207 (197–219) | 195 (184–214) | 115 / 102 | 33 |
| Parts of 16 MiB, read | 232 (225–256) | 212 (209–243) | 306 / 295 | 33 |
| Chunks of 16 KiB in one stream, write | 373 (339–475) | 338 (310–378) | 45 / 47 | 1 |
| Chunks of 16 KiB in one stream, read | 335 (308–549) | 315 (301–400) | 45 / 47 | 1 |

- The parts used the published `Levante.Keyshift` 0.1.0. Memory is bounded without a new format.
- The prototype of the stream did not call a KMS; one call is what the design needs. It was not optimized: it makes one system call per
  chunk. With 64 KiB, which the specification does not allow, the medians were 189–244 ms.
- With a real KMS the parts also wait for the calls: 513 calls one after another at 12 ms are about 6 seconds, 33 calls are 0.4 seconds.

## The design if the answer becomes go

### Construction

| Construction | For | Against |
|---|---|---|
| STREAM, [Hoang, Reyhanitabar, Rogaway, Vizár, 2015](https://eprint.iacr.org/2015/189) | The base of the others, with proofs | A general scheme, not a byte format |
| [Tink AES-GCM-HKDF](https://developers.google.com/tink/streaming-aead/aes_gcm_hkdf_streaming) | In use for years, context in HKDF | No key commitment: we would add our own |
| [`age` payload](https://c2sp.org/age) | Stable specification | No place for a context, ChaCha20-Poly1305 only |
| [FLOE](https://c2sp.org/FLOE), [paper](https://eprint.iacr.org/2025/2275) | Commitment, context, random access, a proof for exactly this use | More complex: key rotation inside the object, a random nonce per segment |
| **[C2SP chunked encryption](https://c2sp.org/chunked-encryption)** with AES-256-GCM (Cobblestone-256) | Commitment, context, range reads, simple, public test vectors, implementations in Go and Python | New: added in June 2026, no tagged version |

The choice is Cobblestone-256 without any change. If its specification is still not tagged when the need appears, the fallback is FLOE, which has
a peer-reviewed paper. Nothing is added to the construction, and Keyshift does not define its own.

| Question | Answer |
|---|---|
| Segment | 16 KiB, fixed by the specification. The last one is always shorter and may be empty |
| Key derivation | A new data key for every object. HKDF-Expand with SHA-512 gives the AES key, the base nonce and the commitment from the data key, a random salt of 24 bytes and the context |
| Nonce | Base nonce XOR the number of the segment, 12 bytes |
| Final segment | No flag: a short segment is the end. An object that ends with a full segment is truncated |
| Key commitment | 32 bytes from the same derivation, checked before the first segment. The same purpose as in [ADR-012](adr-012-wire-prefix-and-commitment.md) |
| Context | The AAD of Wire v1 with its own label `LKS2` and version 2 goes into the derivation. Its SHA-256 goes to the KMS as in [ADR-013](adr-013-wrap-context-binding.md) |
| Limits | `MaxObjectSize` in the policy, 1 GiB by default, 1 TiB at most. At 1 TiB the specification gives the attacker an advantage of 2⁻⁵⁷ for one object |
| ChaCha20-Poly1305 | Not in the first version: the specification speaks of a block cipher |

### Header apart from the data

The object is two pieces. The **body** is exactly one Cobblestone-256 message, readable by other implementations with the data key. The
**header** is about 200 bytes, by calculation for a key wrapped by Transit: the prefix `4B 53 02 00`, version, algorithm, provider, key,
wrapped data key, and a copy of the salt and the commitment. The application stores it in its row, as it stores a record today.

- **Rewrap and migration** change only the header. The new wrapping is verified without the body: the data key, the salt and the context give the
  commitment again. The body is not read. A change of the algorithm still needs re-encryption, and migration refuses it.
- **A header and a body from different objects** differ in the salt and the commitment.
- **Older versions of the SDK** refuse the header. Checked with 0.1.0: `DecryptAsync`, `MigrateAsync` and `ReadUnverifiedRoute` give
  `UnsupportedFormat`. If the header stood in front of a body larger than 17 MiB, they would check the size first and give `InvalidEnvelope`, as for
  damaged data. This is one more reason to keep it apart. `IsEnvelope` returns `false` in every case.
- **Range reads** are possible: segment `k` starts at byte `56 + k × 16400`. A range says nothing about the end of the object, so a length
  is trusted only after the last segment is verified.
- The price: a lost header is a lost object, and two pieces must be written in order, first the body, then the header.

### Data before the end is verified

Every segment is verified before its bytes are returned. But a truncated object is found only at its end, when the beginning has already been given
out.

| Way | Bounded memory | Nothing is given out before the end | Problem |
|---|---|---|---|
| Reader of verified segments | Yes | No | The caller must be able to undo what it has done |
| Temporary file, released at the end | Yes | Yes | Plaintext on the disk, double space |
| Two passes: verify, then decrypt | Yes | No | The storage can change the object between the passes. The second pass must verify again and may fail in the middle |

The first version has the first two ways and no method that returns a `Stream`: `CopyToAsync` into an HTTP response would hide the difference.

```csharp
public interface ILargeObjectEncryptor
{
    // Returns the header after the last segment. If the call fails, there is no header, and the body is garbage.
    Task<byte[]> EncryptAsync(
        Stream plaintext, Stream body, EncryptionContext context, CancellationToken cancellationToken = default);

    // Writes a temporary file next to the target and renames it after the last segment is verified. Deletes it on failure.
    Task DecryptToFileAsync(
        ReadOnlyMemory<byte> header, Stream body, EncryptionContext context, string path, CancellationToken cancellationToken = default);

    // The data comes before the end of the object is verified.
    Task<IncompleteObjectReader> OpenIncompleteAsync(
        ReadOnlyMemory<byte> header, Stream body, EncryptionContext context, CancellationToken cancellationToken = default);
}

public sealed class IncompleteObjectReader : IDisposable
{
    public bool IsComplete { get; }   // true only after the last segment is verified

    // Returns 0 only when IsComplete is true. After a failure every next call fails too.
    public ValueTask<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken = default);
}
```

If `ReadAsync` fails, the caller must discard everything it has received: delete the file, roll back the transaction, break the HTTP
connection instead of ending it normally.

### Boundary of the first version

Included: writing, both ways of reading, `MigrateAsync` for the header, the policy limit, telemetry without sizes per tenant. Not included:
range reads, resuming an interrupted write (a restart takes a new key), parallel segments, a second cipher, adapters for S3 or Azure, a
single-file layout, padding. The size of the object stays visible.

### Checked with the prototype

- All 35 public [test vectors](https://github.com/C2SP/wycheproof/blob/main/doc/c2sp_chunked_encryption.md) for AES-256-GCM pass on
  .NET 10.0.16 and 11.0.1 and as Native AOT on macOS.
- Truncation at the border of a segment, inside it and of the last segment, reordering, repetition, a segment of another object, the last segment
  moved forward and an added byte are refused. Only the correct beginning was given out. Another key or context is refused before the
  first byte.
- `HKDF.Expand` of .NET refuses a key of 32 bytes with SHA-512. The derivation has to be done with two calls of `HMACSHA512`, as RFC 5869
  describes. No new dependency is needed.

Not checked: the behavior with a real KMS and real object storage, Windows and Linux, the command line `age`, the speed of FLOE.

### How a go would be proved

A file above 16 MiB is written and read with a limit on peak memory in CI. The public vectors and our own stored header are in the tests.
Tests cover truncation, reordering, repetition and substitution, a header with another body, and a migration that does not open the body.
Fuzzing covers the header reader and the segment reader. 0.1.0 refuses the header. The Native AOT check includes the new API.

## Impact

| | This decision | If it becomes go |
|---|---|---|
| Threat model | No change | T1 is refined: the data of a large object is given out by verified segments. A new accepted risk: the caller uses the beginning of a truncated object. A new asset: the temporary file. T5 stays: an old header with its old body is valid |
| Wire v1 and its AAD | No change | No change. The header is format version 2 |
| Public API | No change | `ILargeObjectEncryptor`, `IncompleteObjectReader`, `MaxObjectSize`. `IKeyWrappingProvider` does not change |
| Dependencies | No change | None |
| Native AOT | No change | Only `AesGcm` and `HMACSHA512` |

A go needs a refinement of an accepted decision. [ADR-007](adr-007-fail-closed.md) says that on any protection error the operation ends
without data. `DecryptToFileAsync` keeps this. `OpenIncompleteAsync` does not: by the time of the error a part of the data has been given out. The
owner must accept this openly.

## Questions for the owner

On 27 December 2026 the owner accepted all recommendations below. The guide is a separate issue, [#209](https://github.com/gardasar-code/levante-keyshift/issues/209).

1. Is there a real application with objects above 16 MiB? Recommendation: without one, accept the no-go.
2. Should the parts with a manifest become a guide with a tested sample? Recommendation: yes. Otherwise everyone invents the protocol, and
   forgetting the number of parts or the version is easy.
3. If it becomes go: may ADR-007 be refined for `OpenIncompleteAsync`? Recommendation: yes, under this explicit name; or release only
   `DecryptToFileAsync` first.
4. If it becomes go: is a header stored apart from the data acceptable? Recommendation: yes, migration without touching the data is the main gain
   over the parts.

## Consequences and revisit condition

Users with large objects write more code and pay for a KMS change with a rewrite of the data. The comparison with other libraries has to say
that Keyshift has no streams. Nothing has to be supported forever.

Revisit when somebody describes an application for which the parts are not enough: rewriting at a KMS change is too expensive, or the number of KMS
calls is too high. Start the implementation when the specification of the chosen construction also has a tagged version, or with the fallback.
