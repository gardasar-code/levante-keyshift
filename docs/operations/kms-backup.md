[Русский](kms-backup.ru.md) | **English**

# KMS backup and restore

Records can be read only while the KMS has the key that wrapped them. If the KMS is lost without a backup, **all its records are lost**:
the SDK keeps no copy of the keys and does not read through another KMS
([ADR-024](../architecture/decisions/adr-024-kms-loss.md)).

The steps were run on 27 December 2026 with HashiCorp Vault 2.2.3 and OpenBao 2.7.4: one node, raft storage, Shamir unseal keys. For
OpenBao use `bao` instead of `vault`. Other storages and auto-unseal were not tested.

## What to keep

| What | Why |
|---|---|
| A snapshot of the raft storage | Contains the Transit keys, encrypted |
| The unseal keys of the server that made the snapshot | **Without them the snapshot is useless.** The unseal keys of the new server do not open it |
| A way to log in: a root token or an account that existed when the snapshot was made | Tokens of the new server stop working after the restore |
| The server configuration, its TLS certificate and key, external plugins if you use them | They are not in the snapshot |

Keep the snapshot and the unseal keys in different places with different access: together they are all your keys. Names of keys are
visible in a snapshot without unsealing. Do not keep the only copy in a system that itself needs this KMS to start.

With auto-unseal the snapshot depends on the external key that opens the server, so that key needs its own protection from loss.

## When to take a snapshot

**After every creation, rotation and change of settings of a key**, before writing data with it. Encryption does not change a Transit key,
so such a snapshot opens the records written after it too.

- Create a key, take a snapshot, and only then switch `Write` to it. After a rotation the new version is used at once, so
  take the snapshot immediately.
- With `auto_rotate_period` the key changes without you. Take snapshots on a schedule too: records written between a rotation and the next
  snapshot depend on the server alone.
- With a key per tenant, a snapshot is a part of adding a tenant.

```bash
vault operator raft snapshot save keyshift.snap
```

The token needs `read` on `sys/storage/raft/snapshot`. Vault Enterprise can take
[snapshots on a schedule](https://developer.hashicorp.com/vault/docs/enterprise/automated-integrated-storage-snapshots); in the open
source version run the command from your own scheduler.

A copy of a single key with `transit/backup` is not available: it needs `exportable` and `allow_plaintext_backup`, which are
[turned off](vault.md#key) on purpose, because such a copy contains the key in plaintext.

## Restore on a new server

> **Restoring replaces everything on the target server**, not only the Transit keys. Never run it on a server with data you need.

1. Make sure that the old server is stopped and will not come back. If its disk survived, keep it: it may have keys that the snapshot
   does not.
2. Start an empty server of the same version with raft storage. Initialize and unseal it. These keys and this token are temporary:

   ```bash
   vault operator init -key-shares=1 -key-threshold=1
   ```

   ```bash
   vault operator unseal
   ```

   ```bash
   vault login
   ```

3. Restore the snapshot. Without `-force` the server refuses, because its unseal keys are different:

   ```bash
   vault operator raft snapshot restore -force keyshift.snap
   ```

4. Wait until `vault status` shows `Sealed true`. In our runs the server sealed itself about 5 seconds after it had loaded the
   snapshot. OpenBao still looked unsealed right after the command.
5. Unseal it with the keys of the **old** server, as many as its threshold requires:

   ```bash
   vault operator unseal
   ```

   If you have entered a temporary key by mistake, run `vault operator unseal -reset` and start again.
6. Log in with an account or a token of the **old** server and look at the keys. `latest_version` must be the version you expect:

   ```bash
   vault read transit/keys/profile
   ```

7. Set the new `Address` in the settings of the provider and restart the application. Do not change `ProviderId` and `KeyId`: they are
   stored in the records. The certificate of the server must match the new name.
8. Read several old records through the application, including the newest ones. Vault Agent has to log in again if its token was issued
   after the snapshot.
9. Add the other nodes of the cluster and take a new snapshot.

## What a stale snapshot loses

| Record | After the restore |
|---|---|
| Written before the snapshot | Readable |
| Written after the snapshot with a key version that is in it | Readable |
| Written with a version made by a later rotation | **Lost.** The server answers `invalid ciphertext: version is too new` |
| Written with a key created later | **Lost.** The server answers `encryption key not found` |

In both cases the server returns 400, and the SDK reports it as `ProviderRejected`, not as `KeyUnavailable`.

Before you rotate a key after such a restore, or create a missing one again, find the lost records and write down their ids. Their version,
read with `VaultTransitCiphertext.TryReadUnverifiedKeyVersion` (since 0.2.0), is above `latest_version` of the restored key, or their key does
not exist on the server. The next rotation gives the **same version number to another key**:
the lost records and the new ones both have `vault:v2:`, and the lost ones start to fail with `message authentication failed`. You can no
longer tell them apart by the number.

If the lost key belonged to a [search index](search.md), a new one with the same name gives other indexes: stored records are no longer
found, without an error. Build the indexes again.

A restore also brings back what was removed after the snapshot: deleted keys, revoked accounts, a lower `min_decryption_version`. Repeat
these removals. If the key of a tenant was deleted to make the data unreadable, its records are readable again until you do.

## When a restore is too slow

| Loss | What helps |
|---|---|
| One node | A cluster of three nodes. When the leader was removed, reading resumed in about 12 seconds in Vault and in under a second in OpenBao, in one run each |
| Most of the nodes | In OpenBao the remaining node kept decrypting; in Vault it did not |
| The whole site | A prepared server in another place and a rehearsed restore. [Replication between clusters](https://developer.hashicorp.com/vault/docs/enterprise/replication) exists only in Vault Enterprise, we have not tested it |

While the KMS is down, reads and writes fail with `ProviderUnavailable`. If even that is not acceptable for some data, the application can
keep a second record in another KMS: the price is in
[ADR-024](../architecture/decisions/adr-024-kms-loss.md#a-second-record-kept-by-the-application).

## Rehearsal

A backup that has never been restored is not a backup. Repeat steps 2–6 regularly on an isolated server, decrypt a real record there, and
measure the time: this is your downtime. Then destroy the server: it holds all your keys. The restored copy also has the settings of the
production server, so it must not reach the network. HashiCorp describes
[how to isolate it](https://developer.hashicorp.com/vault/docs/sysadmin/snapshots/restore).
