[Русский](README.ru.md) | **English**

# Your own KMS adapter

A complete adapter in a few files. Its "KMS" is a local file of AES-256 keys with versions.

> **Not for production.** The keys lie next to the application: whoever steals its disk or a backup gets both the data and the
> keys. A real KMS never gives its keys away. Take the structure from here, not the key storage.

| File | What it shows |
|---|---|
| [`LocalFileKeyWrappingProvider.cs`](LocalFileKeyWrappingProvider.cs) | The adapter: wrap, unwrap, rewrap, route check, mapping of failures |
| [`LocalFileKmsServiceCollectionExtensions.cs`](LocalFileKmsServiceCollectionExtensions.cs), [`LocalFileKmsOptions.cs`](LocalFileKmsOptions.cs) | Registration and options checked at startup |
| [`LocalKeyFile.cs`](LocalKeyFile.cs), [`LocalKeyFileContent.cs`](LocalKeyFileContent.cs) | The "KMS": in your adapter its client is here |
| [`tests/Tests.Samples`](../../tests/Tests.Samples) | The contract, a record in an application (write, rotation, migration, read), failures |

```bash
dotnet test --project tests/Tests.Samples -c Release
```

Create the key. **This is a task of the administrator, not a step of application startup: every call rotates the key.** Run it once,
under the account of the service: that account will own the file.

```csharp
LocalKeyFile.AddKeyVersion("/var/lib/app/keys.txt", "profile-key");
```

In the application:

```csharp
builder.Services.AddKeyshiftLocalFileKms("local-file", x =>
{
    x.KeysFile = "/var/lib/app/keys.txt";   // full path
    x.KeyIds.Add("profile-key");
});
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
```

```json
"Keyshift": {
  "Policies": [
    { "Purpose": "profile.email", "Write": { "ProviderId": "local-file", "KeyId": "profile-key" } }
  ]
}
```

All policy settings: [configuration](../../docs/reference/configuration.md).

## Steps

1. Create a library with a reference to `Levante.Keyshift.Abstractions`. It does not need the core.
2. Implement `IKeyWrappingProvider`. The object is a singleton and gets concurrent calls.
   - The wrapped key is 1–16384 bytes and must say which key version it was made with. The core stores it as is.
   - `UnwrapAsync` writes the data key with `SecretKey.Import` as the last step. The `SecretKey` belongs to the caller: do not
     dispose it or keep it.
   - Zero your own copies of the data key, also after a failure. Do not put it into a string.
3. Declare only what works in `Capabilities`. The value must not change.
   - `ContextBinding`: the KMS authenticates `WrapContext.Binding`, 32 bytes. Usually it is a parameter called AAD or context.
   - `Rewrap`: a wrapped key can be moved to the latest key version. Return `RewrapResult.Unchanged` if it is already there,
     otherwise every migration rewrites all records.
   - `Batch`: optional, not in this sample. Implement `IBatchKeyWrappingProvider` if the KMS takes many keys in one request.
4. Map every failure to `KeyProviderException`. Let `OperationCanceledException` through when the caller cancels.

   | Failure | Code | `IsTransient` |
   |---|---|---|
   | No key, no access to it | `KeyUnavailable` | No |
   | The KMS does not answer or is overloaded | `ProviderUnavailable` | Yes |
   | Your deadline has passed | `ProviderTimeout` | Yes |
   | Tampering, foreign context, invalid answer | `ProviderRejected` | No |
   | Your own queue of calls is full | `KeyshiftOverloadedException` instead | Always yes |

   Messages must not contain key names, addresses, tokens or the text of the KMS. The same goes for the inner exception: here it is
   dropped, because its message contains the path of the file.
5. Implement `IKeyRouteValidator` if the list of keys is known without a call. Answer "no" only when you are sure.
6. Write an `AddXxx` method: a singleton `IKeyWrappingProvider`, options checked with `ValidateOnStart`. It needs the packages
   `Microsoft.Extensions.DependencyInjection.Abstractions` and `Microsoft.Extensions.Options`. Do not call the KMS at
   startup: otherwise its outage stops the application from starting.
7. Run `KeyWrappingProviderContract` from `Levante.Keyshift.Testing` in your tests, against a real KMS too. If you declare
   `Rewrap`, also call `VerifyRewrapAsync` with a function that rotates the key. If your encryption needs a new nonce each time, as
   AES-GCM does, call `VerifyWrapIsRandomizedAsync` too.
8. Test what the contract does not check. `TestSecretKey` from the same package creates data keys, so a test calls `WrapAsync` and
   `UnwrapAsync` directly.

`VerifyWrapIsRandomizedAsync`, `TestSecretKey` and the check of the version of new wraps are available since 0.2.0.

## What the contract checks and what it does not

| Checked | Not checked: write your own tests |
|---|---|
| The unwrapped key equals the wrapped one, the size is valid | Error codes and `IsTransient`: any `KeyshiftException` passes |
| A wrap does not change or dispose the caller's data key | The adapter does not keep that key after the call |
| A changed wrapped key, garbage and an unknown key are rejected | Failures of the KMS: outage, denied access, invalid answer |
| A foreign binding is rejected, if `ContextBinding` is declared | Secrets and key names in messages and logs |
| After a failure the destination key is empty | Zeroing of your buffers |
| Rewrap keeps the data key and the binding, a repeated one changes nothing. Only with `VerifyRewrapAsync(rotate)` | Old versions stay readable for as long as you have records |
| New wraps use the new version after a rotation. Only with `VerifyRewrapAsync(rotate)` and if `Rewrap` is declared | How soon the adapter notices a rotation if it caches the version: `rotate` must wait for that |
| A batch keeps the order and the bindings, a rejected item does not affect the others. If `Batch` is declared | Large batches and the limits of your KMS |
| A token canceled before the call stops it | Cancellation in the middle of a call, deadlines, retries |
| 16 concurrent calls do not mix up keys | Behavior under load |
| `CanServe` accepts the existing key | `CanServe` rejects an unknown key and accepts a `{tenant}` template |
| Two wraps of one key differ. Only with `VerifyWrapIsRandomizedAsync` | Strength of the encryption: a nonce that repeats later passes |

The contract skips the checks of a capability that is not declared. Compare `Capabilities` in a test of its own.

The tests of this sample do not cover everything either:

- zeroing of the copies of keys on the stack: only the buffer with the key file is checked;
- a rotation while the adapter reads the file, and a power failure during a rotation;
- file permissions and symbolic links on Windows.

## What a network KMS adds

The core has no deadline, no retries and no limit on calls: they are the adapter's job.

- **Deadline** for the whole call with all attempts, reported as `ProviderTimeout`. Tell it apart from cancellation by the caller:
  both arrive as `OperationCanceledException`.
- **Retries** only for overload and connection failures, a few, with a growing random delay, within the deadline. Never for
  `KeyUnavailable` and `ProviderRejected`.
- **Limits** on concurrent calls and on the queue. When the queue is full, throw `KeyshiftOverloadedException`. Limit the size of the
  answer too.
- **TLS** always, with the certificate check on: the request to wrap contains the data key in the clear. Your own CA is trusted for
  this client only, not for the whole process.
- **Access token**: reread it without a restart, keep it out of logs, give it rights only to the needed keys.
- **One client** for the life of the adapter. If the adapter owns it, implement `IDisposable`.

[`src/Keyshift.Vault`](../../src/Keyshift.Vault) does all of this for Vault and OpenBao.
