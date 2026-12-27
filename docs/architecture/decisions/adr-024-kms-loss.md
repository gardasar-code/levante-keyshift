[Русский](adr-024-kms-loss.ru.md) | **English**

# ADR-024. Reading data when the KMS is lost

Status: accepted, [#197](https://github.com/gardasar-code/levante-keyshift/issues/197).

## Context

A record is read only through the KMS that wrapped its key. While that KMS is down the record cannot be read, and if its keys are lost,
the record is lost too. Some libraries wrap a key in several regions and read through another one when the first fails. This ADR answers
whether Keyshift should do the same.

Accepted decisions already say no to a part of it: one write route ([ADR-006](adr-006-one-write-many-read.md)), no automatic choice of
another KMS ([ADR-007](adr-007-fail-closed.md)), a route is compared as a whole ([ADR-009](adr-009-policy-routing.md)).

There are two different losses:

- **the data keys can no longer be unwrapped by anyone**: the KMS storage is destroyed. This is prevented by a copy of the KMS;
- **the KMS does not answer for some time**: this is about the allowed downtime.

### What the KMS itself can do

Checked on 27 December 2026 with HashiCorp Vault 2.2.3 and OpenBao 2.7.4 in containers, raft storage:

| Means | Vault, open source | OpenBao | Checked |
|---|---|---|---|
| Snapshot and restore on a new server | Yes | Yes | Yes: the old server and its disk were deleted, old records are decrypted |
| Cluster of three nodes, the leader is lost | Continues | Continues | Yes: reading resumed in about 12 seconds in Vault and in under a second in OpenBao, one run each |
| Two nodes of three are lost | Transit does not answer | The remaining node still decrypts | Yes, for 30 seconds after the loss. OpenBao documents [reads on standby nodes](https://openbao.org/docs/concepts/ha/) since 2.5.0 |
| Replication to another cluster | [Enterprise only](https://developer.hashicorp.com/vault/docs/enterprise/replication) | No, there is [an open request](https://github.com/openbao/openbao/issues/4031) | **No**, only the documentation was read |
| Snapshots on a schedule by the server | [Enterprise only](https://developer.hashicorp.com/vault/docs/enterprise/automated-integrated-storage-snapshots) | Not studied | No |
| The same key imported into two independent servers | Yes | Yes | Yes: each decrypts what the other encrypted, with `associated_data` |

A Transit key changes only when it is created, rotated or configured. Encryption does not change it. So a snapshot taken after the last
such change is enough to decrypt **every** record, including those written after the snapshot. This was checked too.

## Decision

**No-go.** Keyshift does not add a second wrapping, a composite provider or a switch to another KMS. Wire v1, the policy and the public
API do not change.

1. Loss of the keys is covered by backup of the KMS: [KMS backup and restore](../../operations/kms-backup.md).
2. Loss of a node is covered by a cluster of the KMS.
3. Loss of a site is covered by restoring the KMS elsewhere or by its replication. `ProviderId` is a logical name, so a restored KMS
   needs only a new `Address`: the records and the policy stay the same.
4. An application that must read while a whole KMS is down keeps a second record itself, see below.

## Alternatives

### Two wrappings of one data key

They could be put inside the opaque `wrapped_dek`, which takes up to 16 KiB, or into a new format version.

| Question | Inside `wrapped_dek` | New format version |
|---|---|---|
| `provider_id` and `key_id` | Name a pair, not a KMS. The policy no longer shows who can read the record | Two routes in a record, the policy must compare both |
| Older versions of the SDK | Parse the record, but their provider cannot unwrap it | Refuse with `UnsupportedFormat` |
| Revoking access | Needed in both KMSs. Until it is done in the second one, the record is readable. The same for deleting a tenant's key | The same |
| Strength | The data key is as safe as the **weaker** KMS: breaking either is enough | The same |
| Writing when one KMS is down | Either the write fails, and two KMSs are down more often than one, or the record gets one wrapping and somebody must add the other | The same |
| Migration | `Unchanged` needs a check of both wrappings; a rotation in either KMS means a rewrap | The same, but visible in the format |
| Reading when one KMS is down | Works, but the choice of the KMS is hidden inside the provider, which goes around ADR-007 | Works, contradicts ADR-007 openly |

Both spread the trust to two KMSs for all records in order to survive a rare event.

### A second record kept by the application

Possible today without changes: a second policy with its own `Purpose` writes to another KMS, as with
[two layers](../../operations/two-ciphers.md), but the two records lie side by side. Each has its own data key, and the purpose is in the
AAD, so one cannot replace the other unnoticed. The application decides explicitly when to read the second one.

The price is the same doubled trust and revocation, twice the storage and KMS calls on writes, and the application has to keep the
two records equal. It is paid only for the data that needs it, and it is visible in the code and in the policy.

### One key imported into two KMSs

Works in both open source servers, but the key then exists outside the KMS at least once, and every rotation has to be made by hand in
both. Vault and OpenBao themselves
[advise](https://openbao.org/docs/secrets/transit/) to generate keys inside. Not recommended.

### A key with several regions in a cloud KMS

AWS KMS has [multi-Region keys](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html): the service keeps
the same key in several regions. This confirms that the task belongs to the KMS. There is no adapter for AWS KMS; if one appears
([#150](https://github.com/gardasar-code/levante-keyshift/issues/150)), its design has to consider such keys.

## Who needs it

| Allowed downtime of reads | Enough |
|---|---|
| Hours | Snapshot and a rehearsed restore |
| Seconds, when a node is lost | Cluster of the KMS |
| Minutes, when a site is lost | A prepared server for the restore, or replication in Vault Enterprise |
| None, even when a whole KMS or its vendor is lost | A second record in another KMS |

Only the last row needs more than the KMS gives. Nobody has described such a case to the project. An example would be reading patient
allergies in a hospital during the loss of a data center.

## Consequences and revisit condition

A lost KMS without a backup is still lost data, and the SDK cannot soften this. The operator must take a snapshot after each creation and
rotation of a key and rehearse the restore. While the KMS is down, its records cannot be read.

Revisit when all of this is true: somebody describes a system with the last row of the table; replication of the KMS does not fit it;
a second record kept by the application does not fit either, and it is clear why. Then a new ADR has to change ADR-006, ADR-007 and
ADR-009 openly.
