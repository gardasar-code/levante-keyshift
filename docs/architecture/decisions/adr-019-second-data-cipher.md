[Русский](adr-019-second-data-cipher.ru.md) | **English**

# ADR-019. Second data cipher

Status: proposed, [#90](https://github.com/gardasar-code/levante-keyshift/issues/90).

## Context

A record can already be encrypted twice with keys of two KMSs. Both layers use AES-256-GCM, so a break of AES opens them together. No
such break is known. This is a reserve for data that must stay secret for a long time.

Wire v1 has an algorithm number in every record, in its AAD and in its policy route. Only number 1 is defined.

## Decision

1. Algorithm 2 is ChaCha20-Poly1305 (RFC 8439) from .NET. The key, nonce and tag have the same sizes as in AES-256-GCM, so the
   structure of Wire v1, the AAD and the key commitment do not change. No new dependencies.
2. It is chosen by `AlgorithmId` of a route. The default stays AES-256-GCM, and existing records do not change.
3. Two layers are two ordinary calls with two policies. There is no built-in mode: the [guide](../../operations/two-ciphers.md) shows
   the setup.
4. The wrapping of the inner data key must not use AES either: in Transit that is a `chacha20-poly1305` key. The type belongs to the
   KMS and the SDK cannot check it, so the guide starts with this step.
5. If the write route has another algorithm, migration re-encrypts the record with a new data key and returns `Reencrypted`, the value
   reserved for this (ADR-005). The new envelope is verified at the target like any other move. One data key is never used with two
   algorithms.
6. A platform where the algorithm does not work is a policy error at startup. This is checked by a trial encryption: with OpenSSL in FIPS
   mode .NET reports the cipher as supported although it fails.
7. The list of algorithms stays closed. The public extension point that ADR-011 expected together with a second algorithm is not
   added: nobody needs their own cipher, and a wrong one would break every guarantee of the format.

## Alternatives

| Option | Why not |
|---|---|
| Both ciphers in one envelope | A new format, and one KMS call would have to protect two keys. Two calls already give this with separate KMSs |
| A built-in two-layer mode | More public API before anybody has asked for it. Can be added on top without changing records |
| AES-GCM-SIV | The same AES |
| XChaCha20-Poly1305 | Not in .NET. Its long nonce is not needed: every record has its own key |
| Refuse to migrate between algorithms | Every user would write the same re-encryption, and without verification at the target |

## Consequences and revisit condition

- Older versions of the SDK do not read algorithm 2. Every instance must be updated before the first write.
- ChaCha20-Poly1305 is not approved by NIST, so it does not suit systems that require FIPS.
- During re-encryption the plaintext stays in memory while the KMS answers. A move with the same algorithm only checks it.
- A second cipher does not help if both KMSs, the storage of the KMS or its recorded traffic are in the hands of the attacker.

Revisit when users ask for a built-in mode, or when .NET gets another independent AEAD.
