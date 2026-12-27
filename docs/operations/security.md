[Русский](security.ru.md) | **English**

# Security and limitations

There has been no independent audit. Production readiness is not claimed.
The full analysis is in the [threat model](../architecture/threat-model.md).

## What it protects against

| Threat | Protection |
|---|---|
| Theft of storage or a backup | Data cannot be read without access to the KMS |
| Modification of a record | Authenticated encryption and `key_commitment` |
| Moving a record to another tenant or resource | The context is part of the AAD, and with `ContextBinding` also of the wrapping |
| A record with a substituted address or key | The route is checked against the policy; the address is taken only from configuration |
| Malicious or huge container | Strict parsing; sizes are checked before memory is allocated |
| Leakage through logs | Exceptions, metrics and spans contain no secrets, context or key names |

## What it does not protect against

- A compromised application process: it can decrypt everything its token allows.
- Rolling a record back to a previous version: an old container of the same resource remains valid. Store the revision separately.
- Hiding the size: the ciphertext length equals the data length. The route and the logical key name in the container are in the clear.
- Choice of context: the SDK does not check that the user is entitled to specify it.

## Memory

Data keys and decrypted buffers are zeroed when released. This reduces the risk but is not a guarantee: the garbage collector may
move a data buffer and leave a copy, HTTP and TLS hold their own buffers, the token is stored as a string. Protect memory dumps and
swap with OS facilities.

A string cannot be cleared: .NET has no safe way to do it. `EncryptStringAsync` and `DecryptStringAsync` clear only their own temporary
UTF-8 copy, the string stays until garbage collection. They fit names, addresses and other data that your code already holds as strings. Keep
keys, passwords and tokens in bytes: `EncryptAsync`, `DecryptAsync` and `SensitiveBuffer`.

## Limits

- The data key is single-use, so reuse of a "key and nonce" pair across records is ruled out.
- V1 supports AES-256-GCM and ChaCha20-Poly1305, and only whole objects up to 16 MiB. There is no streaming mode.
- There are no post-quantum algorithms. The algorithm number and format version allow adding them without breaking old records. The
  symmetric scheme with Transit does not use public keys, but TLS to the KMS does: see [below](#post-quantum-status).
- With `CertificateRevocationMode = NoCheck` a revoked KMS certificate is accepted until it expires.
- Packages are not signed with an author certificate. Their origin is confirmed by the GitHub build attestation, their
  contents by the CycloneDX SBOM in every GitHub Release.

## Post-quantum status

| Layer | What protects it today | What a quantum computer changes | Who is responsible |
|---|---|---|---|
| Data | AES-256-GCM or ChaCha20-Poly1305, a separate key for each record | No replacement expected: the ciphers are symmetric ([NIST IR 8547](https://doi.org/10.6028/NIST.IR.8547)) | SDK |
| Wrapping of the data key | AES-256-GCM in Transit with an `aes256-gcm96` key | The same | KMS; you choose the key type |
| TLS key exchange | `X25519MLKEM768` if both sides support it, otherwise an ordinary group such as `X25519` | An ordinary exchange can be broken, and recorded traffic with data keys and the token opened. The hybrid group is meant to prevent this | Platform and KMS |
| Certificate signatures | The algorithm your CA uses, usually ECDSA or RSA | The signature can be forged and the KMS impersonated | Your CA, platform and KMS |
| KMS token | Secrecy: whoever has the token can use it. It is sent only inside TLS | It can be read from recorded traffic. An expired token is useless | KMS sets the lifetime, TLS protects the transfer |

The key exchange matters now: traffic recorded today can be opened later. A forged certificate signature works only against a live
connection, so it does not open old records of traffic. It becomes a threat when such a computer exists.

Hybrid exchange is **supported** where both the platform and the KMS have it, and is then chosen without any setting. It is
**required** nowhere by default: the SDK neither demands nor checks it, and a fallback to an ordinary group is silent. You can require it on
Linux for the whole process, or for one provider with the experimental package `Levante.Keyshift.Vault.StrictTls`. The measured platforms and the instructions are in
[Vault and OpenBao setup](vault.md#post-quantum-key-exchange).

Hybrid exchange does not change certificate signatures, and the SDK has no setting for them. Keep the token lifetime short.

## Supply chain

- Actions in the workflows are pinned by SHA, the gitleaks image by digest. Dependabot proposes updates of the
  actions weekly; the gitleaks image is updated by hand before a release.
- Each job gets only the permissions it needs; none are granted by default.
- CodeQL (`security-extended`) checks the package code and the CI workflows on every PR and weekly.
- Dependencies are restored from lock files, NuGetAudit checks for known vulnerabilities. The exception is the test application of the
  Native AOT check: its compiler package depends on the machine. It is not part of the packages.
