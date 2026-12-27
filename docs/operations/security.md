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
- Equal values, if you use a [search index](search.md) (since 0.2.0): whoever gets the database sees which records are equal and how often a
  value occurs. With few variants this is enough to recognize the values. With a token that has `hmac`, values can be guessed.
- A record forged by someone who has `encrypt` on the key: there is no signature of the author.
- Data after an [export to a partner](exchange.md): it does not expire and cannot be revoked.
- Choice of context: the SDK does not check that the user is entitled to specify it.

## Memory

Data keys and decrypted buffers are zeroed when released. This reduces the risk but is not a guarantee: the garbage collector may
move a data buffer and leave a copy, HTTP and TLS hold their own buffers, the token is stored as a string. Protect memory dumps and
swap with OS facilities.

A string cannot be cleared: .NET has no safe way to do it. `EncryptStringAsync` and `DecryptStringAsync` (since 0.2.0) clear only their own temporary
UTF-8 copy, the string stays until garbage collection. They fit names, addresses and other data that your code already holds as strings. Keep
keys, passwords and tokens in bytes: `EncryptAsync`, `DecryptAsync` and `SensitiveBuffer`.

### Forbid memory dumps

A dump holds everything the process had in memory: data keys, decrypted data and the KMS token. A dump is made in several ways, and
**no single setting closes them all**:

| Way | What closes it |
|---|---|
| `dotnet-dump`, `dotnet-trace` and other tools through the diagnostic socket, a debugger, a profiler | `DOTNET_EnableDiagnostics=0` in the environment of the process |
| The dump that .NET itself writes on a crash | Do not set `DOTNET_DbgEnableMiniDump=1`. It is off by default. **`DOTNET_EnableDiagnostics=0` and `ulimit -c 0` do not turn it off** |
| The core file that the Linux kernel writes on a crash | `ulimit -c 0`; in Docker `--ulimit core=0`, in systemd `LimitCORE=0` |
| A core dump that the kernel passes to a program | The kernel [ignores the limit](https://man7.org/linux/man-pages/man5/core.5.html) if `/proc/sys/kernel/core_pattern` starts with `\|`. Configure that program: for `systemd-coredump` it is `Storage=none` and `ProcessSizeMax=0` |
| Swap | Turn it off or encrypt it. In Docker give `--memory-swap` the same value as `--memory` |

Check a running process on Linux, where `<pid>` is its number:

```bash
tr '\0' '\n' < /proc/<pid>/environ | grep -E 'EnableDiagnostics|DbgEnableMiniDump'
grep 'core file' /proc/<pid>/limits
cat /proc/sys/kernel/core_pattern
```

**Kubernetes.** The variable is set in the [example](kubernetes.md). A pod has no field for `ulimit`, and in the test cluster the limit was
`unlimited`. Set it in the container runtime of the node or start the application through a shell:
`sh -c 'ulimit -c 0; exec dotnet App.dll'`. An image without a shell leaves only the first way. `core_pattern` is common to the whole node.
With a read-only file system there is nowhere to write the socket or a dump, but a volume mounted for writing, such as `/tmp`, brings this
back. By default the kubelet gives pods no swap; if the node uses `LimitedSwap`, encrypt the swap.

**The cost.** The debugger, the profiler, `dotnet-dump`, `dotnet-trace`, `dotnet-counters` and `dotnet-gcdump` stop working for this process, and
so do monitoring agents that load as a profiler. The variable is read at startup: to investigate a failure you have to restart the process
without it. Do that on a copy without real data. [Metrics and traces of the SDK](../reference/telemetry.md) keep working.

**The limits.** The settings prevent accidental dumps and files left on a disk. They do not stop:

- `root` on the machine or the node: it reads the memory directly.
- Another process of the same user, if the system lets it read the memory. In our test `createdump`, which is a part of the .NET runtime, saved the
  memory of a process with `DOTNET_EnableDiagnostics=0`. Do not run anything else under the user of the application and limit `kubectl exec`.
- Code inside the process itself.
- A snapshot of a virtual machine and hibernation.

**What was checked** on 27 December 2026 in Linux containers, arm64, on .NET 10.0.15 and 11.0.1 with a program that holds a fake secret:

- Without protection the secret was found in the output of `dotnet-dump`, in the crash dump of .NET and in the core file.
- With `DOTNET_EnableDiagnostics=0` `dotnet-dump` and `dotnet-trace` cannot connect. With the limit 0 there is no core file.
- With `--memory-swap` equal to `--memory` the swap limit of the container is 0.
- In Kubernetes 1.37.0 (kind) the example works with the variable. With `/tmp` open for writing the socket appears without the variable and
  does not appear with it.

Not checked: Windows, macOS, x64, systemd, a core dump passed to a program, encrypted swap, a debugger, a profiler, `dotnet-counters` and
`dotnet-gcdump`. What is said about them comes from the documentation. Microsoft describes the variable in
[Diagnostic port](https://learn.microsoft.com/dotnet/core/diagnostics/diagnostic-port) and the crash dumps in
[Collect dumps on crash](https://learn.microsoft.com/dotnet/core/diagnostics/collect-dumps-crash).

## Limits

- The data key is single-use, so reuse of a "key and nonce" pair across records is ruled out.
- V1 supports AES-256-GCM and ChaCha20-Poly1305, and only whole objects up to 16 MiB. There is no streaming mode:
  [larger files are cut into parts](large-objects.md).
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
