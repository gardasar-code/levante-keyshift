[Русский](adr-009-policy-routing.ru.md) | **English**

# ADR-009. Policy routing by purpose

Status: accepted.

## Decision

A global `ActivePolicy` cannot express different keys for different data and contradicts ADR-006. A policy describes a `purpose`: one `Write` route and a list of `Read` routes.

Tenants are set by a mode: `Any`, `List` or `KeyTemplate` (the `{tenant}` marker in `KeyId` is replaced with the 32 hexadecimal digits of the TenantId). The route from the container is compared against a prebuilt triple as a whole: a Cartesian product of lists is impossible.

The policy snapshot is immutable and is replaced atomically. `IOptionsMonitor` does not fit: on an invalid update it throws an exception instead of keeping the previous value. Our own holder keeps the old snapshot, writes the error to the log and increments `keyshift.policy.reloads` with `outcome=rejected`.

## Consequences and revisit condition

Revisit if routing by attributes other than purpose and tenant becomes necessary.
