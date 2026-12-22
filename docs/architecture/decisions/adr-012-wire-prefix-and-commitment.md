[Русский](adr-012-wire-prefix-and-commitment.ru.md) | **English**

# ADR-012. Format prefix and key commitment

Status: accepted.

## Decision

The protobuf is preceded by 4 bytes `4B 53 01 00`. Without them an envelope cannot be reliably told apart from old plaintext data.

Field 9 contains `HMAC-SHA256(DEK, "LKS1-commit" || AAD)`. AES-GCM does not bind the ciphertext to the key, so a container readable under two DEKs is possible. The commitment closes this for 32 bytes and one HMAC. It does not depend on the wrapped key, so it is preserved when the KMS changes.

Parsing is done by our own strict reader without `Google.Protobuf`: the standard one accepts duplicates and unknown fields.

## Consequences and revisit condition

The format has not been released yet. After the first write in production any change requires a new version.
