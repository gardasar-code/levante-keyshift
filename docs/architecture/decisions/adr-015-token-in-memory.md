[Русский](adr-015-token-in-memory.ru.md) | **English**

# ADR-015. The Vault token stays a string

Status: accepted.

## Decision

`TokenFileSource` keeps the current token in a `string`. The file buffer it is read from is cleared.

A clearable buffer was considered and rejected. `HttpClient` accepts a header value only as a string, so the buffer would have to be turned into a new string for every request. One long-lived copy would be replaced by many short-lived ones that stay in the heap until garbage collection: more copies, not fewer. In both cases the token is also in the HTTP and TLS buffers, which the SDK does not control.

Only our own HTTP transport would avoid the string. A connection pool, response parsing and timeouts in the place that sees the token and the DEK are a greater risk than the one being removed.

## Consequences and revisit condition

Whoever reads the process memory gets the token. Such an attacker also sees the data keys and the data, so protection is outside the SDK: short-lived tokens, a role with `encrypt` and `decrypt` only, no memory dumps, encrypted swap.

Revisit if `HttpClient` starts accepting header values as bytes.
