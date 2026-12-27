[Русский](adr-020-archive-for-recipient.ru.md) | **English**

# ADR-020. Archives for a recipient without access to the KMS

Status: accepted, [#63](https://github.com/gardasar-code/levante-keyshift/issues/63). Refined in
[ADR-022](adr-022-data-for-outside-recipient.md).

## Context

An archive may have to be handed to somebody who has no access to the original KMS. If they have their own KMS, migration already
solves this. If they only have a public key, the data key would have to be protected with it, and for a long-lived archive that must
be done with a post-quantum scheme.

Keyshift stores no public-key cryptography today: data keys are wrapped with symmetric keys. Nobody has described a concrete archive
yet.

ML-KEM agrees on a new secret, it does not wrap an existing key. A complete protocol is needed around it:

- [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) defines ML-KEM for CMS, without a hybrid with a classical algorithm;
- the post-quantum version of HPKE is [still a draft](https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/);
- [age](https://pkg.go.dev/filippo.io/age) 1.3.0 and newer has hybrid recipients with X25519 and ML-KEM-768.

## Decision

1. Do not add recipients with public keys to Keyshift: neither a provider nor a field of the format.
2. To hand over an archive, the application decrypts the records and encrypts the export as a whole for the recipient with a complete
   tool, for example `age` with a post-quantum recipient.
3. If the recipient has their own Vault or OpenBao, use ordinary migration.

## Alternatives

| Option | Why not |
|---|---|
| A provider that wraps the data key with a public key | It cannot unwrap, so migration cannot verify the result (ADR-013, ADR-018). A lost record would be noticed only by the recipient |
| Our own combination of ML-KEM and AES | Our own cryptographic protocol |
| CMS with ML-KEM | The standard is new and not hybrid. .NET 11 supports it, but not on Windows and macOS, see [ADR-022](adr-022-data-for-outside-recipient.md) |

## Consequences and revisit condition

During the export the application sees the plaintext, and the archive is no longer bound to the tenant and the object of each record: the
recipient relies on the archive as a whole. Keyshift gets no new dependencies and no new format.

Revisit when both are true: somebody describes an archive for which exporting is not enough, for example the records must stay encrypted
separately, and .NET or a maintained library has a standard hybrid scheme.

Both conditions were checked on 27 December 2026 and are not met, see [ADR-022](adr-022-data-for-outside-recipient.md).
