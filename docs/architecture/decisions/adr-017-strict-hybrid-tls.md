[Русский](adr-017-strict-hybrid-tls.ru.md) | **English**

# ADR-017. Mandatory hybrid TLS to the KMS

Status: accepted, [#58](https://github.com/gardasar-code/levante-keyshift/issues/58).

## Context

Some owners need `X25519MLKEM768` for one KMS connection and a refusal otherwise. .NET 10 and 11 cannot choose TLS groups for one connection. The default depends on the platform: OpenSSL 3.5 negotiates the hybrid group, the `aspnet:10.0` image and macOS do not.

There is one more limit. For an `https` address `SocketsHttpHandler` always adds its own TLS. A replacement TLS stack can be plugged in only through `ConnectCallback` with an internal `http` address, or together with our own HTTP client.

## Decision

1. **Now:** do not add a transport. On Linux the group can be [required for the whole process](../../operations/vault.md#requiring-the-group-on-linux) through the OpenSSL configuration, and CI checks the negotiated group ([#57](https://github.com/gardasar-code/levante-keyshift/issues/57)).
2. **If a user needs the guarantee for one provider:** an optional experimental package with `BouncyCastle.Cryptography`. The core and `Levante.Keyshift.Vault` do not depend on it.
3. **Setting:** one mode with two values, `SystemDefault` and `RequireX25519MLKEM768`. No list of groups and no "preferred" mode: a silent fallback is what the strict mode must exclude. It is turned on by a registration call, because an older version ignores unknown JSON settings.
4. HTTP stays in `SocketsHttpHandler`. The package is not released until tests prove that the internal `http` address has no plaintext path: no proxy, no other connection method, no request before the handshake is complete.

## Alternatives

| Option | For | Against |
|---|---|---|
| OpenSSL configuration of the process | Works today, no code | Linux with OpenSSL 3.5 only; affects all TLS of the process |
| Bouncy Castle over `ConnectCallback` | Managed code, MIT, no native files | Internal `http` address; server checks, mTLS and pooling must be repeated; a new connection cost twice the latency and about 14–16 times the allocations in the review |
| Fluxzy fork of Bouncy Castle | Ready asynchronous API | Made for another product, may break compatibility |
| libcurl or OpenSSL through P/Invoke | Mature TLS | Native files for every platform, their updates and SBOM |
| Own HTTP client | No internal address | Rejected in ADR-015: more risk where the token and the data key are visible |
| TLS proxy next to the application | No code in the SDK | The leg to the proxy is plaintext or separate TLS; one more component |
| Wait for .NET | The best final state | No date; dotnet/runtime#132239 proposes only to show the group |

## Consequences and revisit condition

> 23 December 2026: work on point 2 started at the owner's request ([#59](https://github.com/gardasar-code/levante-keyshift/issues/59), [#60](https://github.com/gardasar-code/levante-keyshift/issues/60)). The package is in the repository and is not released: point 4 still applies.
>
> 24 December 2026: the tests prove point 4 on Linux, Windows and macOS, and the owner decided to release the package as experimental, starting with `0.1.0-preview.5`.

Until point 2 the SDK does not promise post-quantum protection of the connection. With the package, security fixes of one more TLS stack become our responsibility, and the token and the data key pass through its managed buffers.

A handshake failure must reach `SocketsHttpHandler` as `AuthenticationException`: then the adapter does not retry it.

Revisit when .NET allows choosing the groups for one connection: the setting stays, the package is no longer needed.
