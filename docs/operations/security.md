[Русский](security.ru.md) | **English**

# Security and limitations

There has been no independent audit. Production readiness is not claimed.
The full analysis is in the [threat model](../architecture/threat-model.md).

## What it protects against

| Threat | Protection |
|---|---|
| Theft of storage or a backup | Data cannot be read without access to the KMS |
| Modification of a record | AES-256-GCM and `key_commitment` |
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

## Limits

- The data key is single-use, so reuse of a "key and nonce" pair across records is ruled out.
- V1 supports only AES-256-GCM and whole objects up to 16 MiB. There is no streaming mode.
- There are no post-quantum algorithms. The algorithm number and format version allow adding them without breaking old records. The symmetric
  AES-256 scheme with Transit does not use public keys, but TLS to the KMS does.
- With `CertificateRevocationMode = NoCheck` a revoked KMS certificate is accepted until it expires.
- Packages are not signed with an author certificate. Their origin is confirmed by the GitHub build attestation, their
  contents by the CycloneDX SBOM in every GitHub Release.

## Supply chain

- Actions in the workflows are pinned by SHA, the gitleaks image by digest. Dependabot proposes updates weekly.
- Each job gets only the permissions it needs; none are granted by default.
- CodeQL (`security-extended`) checks the package code on every PR and weekly.
- Dependencies are restored from lock files, NuGetAudit checks for known vulnerabilities.
