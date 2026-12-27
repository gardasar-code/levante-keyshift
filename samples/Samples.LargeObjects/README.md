[Русский](README.ru.md) | **English**

# An object larger than 16 MiB

Stores a file of any size as ordinary records, parts and a manifest, and takes the same memory for any size. When to use it, how to delete and
to migrate such objects: [Objects larger than 16 MiB](../../docs/operations/large-objects.md).

## Run

You need the .NET 11 SDK with the .NET 10 runtime. From the root of the repository, with the size in MiB:

```bash
dotnet run --project samples/Samples.LargeObjects -- 300
```

The demo uses an in-memory KMS and a temporary folder, which it deletes at the end. It writes random data, reads it back, reads a range, deletes the last
part and shows that the object is then refused.

## How it works

| File | What it does |
|---|---|
| `LargeObjectStore.cs` | Cuts, encrypts, checks and reads. This is the part to copy |
| `ObjectManifest.cs` | Version, length and size of a part. The number of parts is calculated from them |
| `FileStorage.cs` | Keeps the envelopes in files. Replace it with your object storage, and keep the manifest in your database |

`WriteAsync` stores the manifest after all parts, so an unfinished write is not visible. `ReadAsync` passes on only decrypted bytes, but after an
error they are only the beginning: use the result when the method has completed. `CleanAsync` deletes versions that have not been current
for long enough, and the parts of failed writes. It does nothing for an object without a manifest: if the very first write failed, call `Delete`.
If the application is killed, a file `*.tmp` may stay in the folder of the object. It is encrypted.

The buffer with the plaintext is cleared after a write. Your source and destination streams have buffers of their own, which the sample does not see.

## Tests

```bash
dotnet test --project tests/Tests.Samples
```
