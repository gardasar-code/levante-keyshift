[Русский](tenant-deletion.ru.md) | **English**

# Deleting the data of a tenant

If every tenant has its own key in the KMS, deleting that key makes all records of the tenant unreadable at once, including the ones in
database backups that you cannot edit.

> **This cannot be undone.** Neither the SDK nor the KMS can bring a deleted key back, unless you have a copy of the KMS itself.
> This page describes the technical steps and is not legal advice: whether they are enough for your obligations is for a lawyer to decide.

## When this works

The tenant must have had its own key **from its first record**. In the policy this is the `KeyTemplate` mode:

```json
"Tenants": { "Mode": "KeyTemplate" },
"Write": { "ProviderId": "vault-a", "KeyId": "profile-{tenant}" }
```

In the adapter: `"Keys": [ { "KeyId": "profile-{tenant}", "TransitKeyName": "profile-{tenant}" } ]`. The key is created by whoever adds the
tenant, not by the application:

```bash
vault write transit/keys/profile-0a1b2c3d4e5f60718293a4b5c6d7e8f9 type=aes256-gcm96 exportable=false allow_plaintext_backup=false
```

**If records used a shared key before**, first [move](migration.md) them to the key of the tenant. This does not help the old copies: a record in a
backup made before the move is still readable while the shared key exists. The shared key can be deleted only when no tenant needs
it.

## Permissions

The application role gets only `update`, here for the keys of all tenants:

```hcl
path "transit/encrypt/profile-*" { capabilities = ["update"] }
path "transit/decrypt/profile-*" { capabilities = ["update"] }
```

**Do not grant `create`.** With it, the first write after the deletion silently creates a new key with the same name. It does not open the old records,
but the data of the tenant starts to accumulate again. Deleting keys is the right of an operator, not of the application.

## Steps

The name of the key below is `profile-0a1b…`: the 32 hexadecimal digits are the `TenantId`.

1. **Stop everything that writes data of the tenant:** requests, queues, background jobs, imports. Export what the tenant is entitled to
   receive.
2. **Check the route of every record of the tenant** with `EnvelopeFormat.ReadUnverifiedRoute`. It needs neither the KMS nor the
   context. Every `KeyId` must contain this `TenantId`. A record with another key would stay readable: move it first. If there are several
   purposes or providers, write down all keys of the tenant. Add the keys of its [search indexes](search.md): the records do not show them.
   Repeat steps 3 and 4 for them; the path is `transit/hmac/…`.
3. **Rehearse: forbid the key without deleting it.** Add rules for this tenant to the policy of the application. An exact path takes
   precedence over `profile-*`:

   ```hcl
   path "transit/encrypt/profile-0a1b2c3d4e5f60718293a4b5c6d7e8f9" { capabilities = ["deny"] }
   path "transit/decrypt/profile-0a1b2c3d4e5f60718293a4b5c6d7e8f9" { capabilities = ["deny"] }
   ```

   Reading and writing for this tenant now fail with `KeyUnavailable`, other tenants keep working. If something important broke, remove
   the rules: access comes back. Do the same for every role that can use the key, such as the migration job.
4. **Delete the key.** The server refuses until this is allowed explicitly:

   ```bash
   vault write transit/keys/profile-0a1b2c3d4e5f60718293a4b5c6d7e8f9/config deletion_allowed=true
   vault delete transit/keys/profile-0a1b2c3d4e5f60718293a4b5c6d7e8f9
   ```

   Compare the name with the `TenantId` once more before the second command. All versions of the key are deleted.
5. **Check the result**, see below.
6. **Write down the names of the deleted keys outside the KMS.** After restoring the KMS from a copy, delete them again.
   Take a new snapshot of the KMS now and let the older ones expire: they still contain the key.

## How to check

| Check | Expected |
|---|---|
| `vault read transit/keys/profile-0a1b…` | The key is not found |
| Read a record of the tenant, also one from a backup | `ProviderRejected`; `KeyUnavailable` if the rules of step 3 are still there |
| Write a record for the tenant | `KeyUnavailable`, and the key has not appeared again |
| Read a record of another tenant | Works |

In a batch the records of the deleted tenant get an error, the others are read. The error does not say that the key was deleted: a
damaged record also gives `ProviderRejected`. So look at the key itself too, not only at the error.

The SDK does not cache data keys: a running application loses access without a restart.

## What remains

- **Copies of the KMS.** Whoever restores a copy made before the deletion gets the key back, and with it every record. The data is
  gone for good only when all such copies have expired. The same applies to a key exported with `transit/backup`, if this was
  allowed.
- **Data that has already been decrypted:** caches, full-text search indexes, logs, reports, exports, files given to partners, the memory of the
  application, plaintext columns and their backups. Deleting the key does not affect them.
- **[Search indexes](search.md).** They have their own key: delete `email-index-{tenant}` of this tenant in the same way, otherwise guesses
  about its data can still be checked. The stored indexes still show which records were equal.
- **Records under other keys**, see [above](#when-this-works).
- **The records themselves and their metadata.** The container shows the length of the data and the `KeyId`, which contains the
  `TenantId`. Delete the rows as usual where you can.
- **The audit log of the KMS** keeps the name of the key.

## What was checked

On HashiCorp Vault 2.2.3 and OpenBao 2.7.4:

- all steps and checks above, with and without `ContextBinding`: `TenantDeletionTests`;
- a role with `create` creates the key again, and a copy under a shared key stays readable: `TenantDeletionTests`;
- by hand on 27 December 2026: `operator raft snapshot restore` of a snapshot made before the deletion brings the key back, and the old
  ciphertext is decrypted.

**Not verified:** replication in Vault Enterprise, other storage backends, `transit/restore`.
