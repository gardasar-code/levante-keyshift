[Русский](adr-016-local-route-check.ru.md) | **English**

# ADR-016. Local check of policy routes

Status: proposed, [#49](https://github.com/gardasar-code/levante-keyshift/issues/49).

## Context

A policy with a `KeyId` that the provider does not know passes validation and replaces the working policy. The core cannot see the mistake: by ADR-002 and ADR-014 it knows nothing about the provider's key list. For Transit that list is fixed at startup, so the answer is available without the network.

## Decision

`Abstractions` gets an optional interface with one method: can the provider serve this `KeyId` for at least one tenant? The value comes from the policy as is, with the `{tenant}` marker. The answer is local: no network calls and no waiting. "No" is an error of the policy at startup and on reload; the previous policy stays.

"No" means only that the key is **certainly** absent. A policy template with separate `Keys` entries for each tenant is a working configuration, and the adapter answers "yes" for it. A missing tenant is still found on the call, as `KeyUnavailable`.

A provider without the interface is not checked, as now. The Transit adapter and the test KMS implement it.

## Alternatives

- **A new method in `IKeyWrappingProvider` with a default implementation.** One type fewer, but a wrapper around a provider would silently inherit "not checked", and the minimal port of ADR-002 grows.
- **An internal interface.** No public API, but third-party adapters cannot take part.
- **A trial KMS call on reload.** Also checks permissions, but a KMS outage would block a policy change, including the one that moves away from the failed KMS.
- **Leave it.** The error is found on the first write, after the working policy is gone.

## Consequences and revisit condition

The public API grows by one type. A configuration with a stale `Read` route stops starting: a breaking change. The check does not prove that the key exists on the server or that the token has access to it.

Revisit if a provider appears whose key list changes at runtime.
