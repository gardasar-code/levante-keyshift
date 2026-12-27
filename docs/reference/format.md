[Русский](format.ru.md) | **English**

# Wire v1

One object is exactly one container. The object boundary is defined by the storage or transport. Schema:
[envelope.proto](../../contracts/envelope.proto). Later versions of the SDK keep reading it: [compatibility](compatibility.md).

## Structure

`4B 53 01 00` (`KS`, major version 1, reserved 0), followed by the protobuf message `Envelope`.

| Field | Condition |
|---|---|
| 1 `format_version` | Required, equal to 1 |
| 2 `algorithm_id` | Required. 1 is AES-256-GCM, 2 is ChaCha20-Poly1305 ([RFC 8439](https://www.rfc-editor.org/rfc/rfc8439)). Both use a 256-bit key |
| 3 `provider_id`, 4 `key_id` | Required, ASCII `[a-z][a-z0-9-]{0,62}` |
| 5 `wrapped_dek` | Required, 1–16384 bytes. For Transit — UTF-8 strings `vault:vN:…` |
| 6 `nonce`, 8 `tag` | Required, exactly 12 and 16 bytes |
| 7 `ciphertext` | 0–16 MiB. Absence means empty data; an explicit zero length is allowed |
| 9 `key_commitment` | Required, 32 bytes |

The whole container is at most 17 MiB. Sizes are checked before memory is allocated.

## Strict parsing

Rejected: duplicate and unknown fields, wrong wire type, a varint in non-minimal form or longer than
5 bytes, a value greater than `uint32`, truncation and trailing bytes, a missing required field. Field order is not
checked on read. Writing always goes in ascending field number order; an empty `ciphertext` is omitted.

An unknown version or algorithm yields `UnsupportedFormat`; all other violations yield `InvalidEnvelope`. The version and the algorithm
are written first and are checked as soon as they are read, so a record of a newer format is not taken for a damaged one.

## AAD

Concatenation, all numbers are uint32 big-endian:

1. ASCII `LKS1`.
2. `format_version`, `algorithm_id`.
3. TenantId, 16 bytes in network byte order: `Guid.ToByteArray(bigEndian: true)`.
4. `LP(Purpose)`, `LP(ResourceId)`, where `LP` is the UTF-8 length followed by the bytes themselves.

Each string takes 1–256 bytes of UTF-8. `Guid.Empty` is forbidden. UTF-8 is strict: a lone surrogate
is rejected. Unicode is **not normalized**: the composed and decomposed forms of `é` are different contexts; the application
must pass the same form.

The route and `wrapped_dek` are not part of the AAD, so changing the KMS does not change the data.
`EnvelopeFormat.ReadUnverifiedRoute` returns the route without the KMS, and `EnvelopeFormat.ReadUnverifiedWrappedKey` (since 0.2.0) returns `wrapped_dek`
as it is. Neither is authenticated. For Transit, `VaultTransitCiphertext.TryReadUnverifiedKeyVersion` (since 0.2.0) reads the number `N` from `vault:vN:…`
([ADR-023](../architecture/decisions/adr-023-key-version-in-record.md)).

## Binding in the KMS

If the key in the KMS is bound to the context (`ContextBinding`), the KMS also checks SHA-256 of the AAD: the Vault adapter passes it as
`associated_data` ([ADR-013](../architecture/decisions/adr-013-wrap-context-binding.md)). In `KeyTemplate` mode `{tenant}` in `KeyId` is
replaced with the 32 lowercase hexadecimal digits of the TenantId. Both rules are as permanent as Wire v1.

## Key commitment

`HMAC-SHA256(key: DEK, data: "LKS1-commit" || AAD)`. Compared in constant time before decryption.

## Search index

The [search index](../operations/search.md) is not in the container: the application stores it next to the container. It is as permanent as
Wire v1, 32 bytes:

`HMAC-SHA256(key: index key, data: SHA-256("LKS1-index" || TenantId || LP(Purpose) || LP(value)))`

TenantId and `LP` are the same as in the AAD, but the value may be empty and is not limited to 256 bytes. The KMS receives only the SHA-256.
The name of the index in the policy is not a part of the input. Transit always calculates with version 1 of the key and `sha2-256`.

## Reference vector

[tests/vectors/vector.json](../../tests/vectors/vector.json) and `vector.chacha20.json` next to it, and `vector.search-index.json` for the search index, contain only public test keys.
Reproduction is described in [tests/vectors/README.md](../../tests/vectors/README.md).
