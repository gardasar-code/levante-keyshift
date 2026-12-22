[Русский](adr-011-buffers-and-key-ownership.ru.md) | **English**

# ADR-011. Buffer API and DEK ownership

Status: accepted.

## Decision

The hot path writes to `IBufferWriter<byte>`; decryption returns a `SensitiveBuffer`, which is zeroed on dispose.

`SecretKey` stores 32 bytes in a pinned buffer and is created only inside the SDK. That is why `UnwrapAsync` does not return a key but fills the one passed in: a third-party adapter can be written without a public constructor. The bytes are accessed through a callback under a lock, which rules out a race with `Dispose`.

`SensitiveBuffer` uses its own array, not `ArrayPool`: otherwise a slice kept after dispose would show someone else's data.

The algorithm registry is closed. A public SPI will be opened together with a second algorithm in a separate ADR.

## Consequences and revisit condition

Clearing all copies cannot be guaranteed in a managed runtime. This is recorded in the limitations.
