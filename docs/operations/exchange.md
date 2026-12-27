[Русский](exchange.ru.md) | **English**

# Giving data to a partner

A partner without access to your KMS needs a part of the data. Keyshift protects records in your storage and has no recipients with
public keys, so the application decrypts the records and encrypts the export for the partner with another tool
([ADR-022](../architecture/decisions/adr-022-data-for-outside-recipient.md)). This page says how to do it safely.

## Which way to choose

| The partner has | What to do |
|---|---|
| Keyshift and their own Vault or OpenBao, reachable from your application | Copies of the selected records, [migrated](migration.md) to their KMS by a separate job with its own policy: they stay encrypted, only the wrapping of their keys changes. Give the context of each record too, and agree on `ProviderId` and `KeyId`: the partner registers their KMS under the same names. **Do not change the policy of the application itself:** new records would be protected by the partner's KMS |
| Nothing special | [age](https://age-encryption.org) with a hybrid key, as described below |
| OpenPGP, and cannot use anything else | A file for their OpenPGP key. Ask which algorithms their program supports: most keys in use are not post-quantum. There is no sample for this way. Post-quantum OpenPGP depends on the partner's program and its build: [what we checked](../architecture/decisions/adr-022-data-for-outside-recipient.md#check-of-openpgp) |

The `age` key described here combines ML-KEM-768 with X25519: the file stays closed as long as one of the two holds. It matters for data
that somebody may copy today and try to open in ten years.

## 1. The partner creates a key

`age` 1.3.0 or newer is needed, from the [releases of the project](https://github.com/FiloSottile/age/releases) or a package manager. The commands on this page are for
bash. On Windows use Git Bash or WSL: PowerShell writes text files differently, and the fingerprint would not match.

```bash
age-keygen -pq -o key.txt
age-keygen -y key.txt > partner.txt
```

- `key.txt` is the private key. It never leaves the partner. A lost key cannot be restored: the partner keeps a copy in a safe place.
- `partner.txt` is the public key, one long line that starts with `age1pq1`. The partner sends it to you.

**Check the key over another channel.** Whoever replaces the key on its way reads the whole export. Both sides calculate the fingerprint
and compare it by phone or in person, not in the same letter:

```bash
tr -d '\r\n' < partner.txt | sha256sum   # on macOS: shasum -a 256
```

Keep the key file and the fingerprint in the configuration of the export and change them only through a review.

## 2. A trial file

Send an export with invented records first. The partner opens it, counts the records and confirms the export id. Only then send real data.

## 3. The export

The sample [Samples.PartnerExport](../../samples/Samples.PartnerExport/README.md) decrypts records one by one and passes them to `age`
through stdin as a tar archive. Copy it into your application and replace the source of the records.

- **Who sees the plaintext:** the memory of your application, the memory of `age`, and the partner. It is not written to your disk. The
  usual [limits of memory](security.md) apply: forbid dumps, encrypt swap.
- **Who may export:** the SDK does not check it. Restrict the job, and record who sent what, to whom, and with which export id.
- **Pin the program:** full path and SHA-256 of `age` itself. GitHub shows hashes of the archives, and the project publishes
  [proofs](https://github.com/FiloSottile/age/blob/main/SIGSUM.md) that they are its own.
- **Do not close stdin after an error.** For `age` the end of the input means the end of the data: it completes a valid file with a part
  of the records and returns 0. The sample stops the process first, and the last file of the archive, `manifest.json`, has the number of
  records.

## 4. Confirm the sender

Anybody who knows the public key of the partner can encrypt a file for it: `age` does not say who made the file. Send it over a channel
where the partner knows it is you, for example SFTP or HTTPS with a login, or sign the encrypted file:

```bash
ssh-keygen -Y sign -f sender_key -n export export.age
```

The partner has your public key in `senders.txt`, received and checked like theirs. It is one line with your name before
the key, the same name as after `-I` below:

```text
sender@example.com ssh-ed25519 AAAA...
```

The file is opened only if this command ends with the code 0:

```bash
ssh-keygen -Y verify -f senders.txt -I sender@example.com -n export -s export.age.sig < export.age
```

A signature with an ordinary SSH key is not post-quantum. That is enough to check the sender on delivery, but not to prove it many years
later. Send the export id and the number of records together with the file: an old file with a valid signature is noticed by its id.

## 5. The partner opens the file

```bash
age -d -i key.txt -o export.tar.part export.age && mv export.tar.part export.tar &&
  mkdir export && tar -xf export.tar -C export && cat export/manifest.json
```

**The file may be used only after the exit code 0.** If the end of the file is lost, `age` has already written the beginning, and it looks
like ordinary data. That is why the result goes to a temporary name first. Then compare `exportId` with the letter and `records` with the
number of files in `export/records`. If anything does not match, delete the result and ask for a new export.

## What age does not give

| Not given | What to do |
|---|---|
| The sender | A signature or an authenticated channel, step 4 |
| Expiry | Agree with the partner when they delete the data |
| Revocation | None: whoever has the file and the key reads it forever. Send only what is needed |
| The link of a record to its tenant and object | It ends at the export. From then on the partner is responsible for the data |
| Hidden size | The size of the file shows the size of the data |

## If the key changes or is lost

- **A new key:** repeat steps 1 and 2. Old files are opened only with the old key.
- **A lost key:** nobody can open the files, including you. Make a new export for a new key.
- **A stolen key:** consider everything ever encrypted for it as read. Stop the exports, tell the owner of the data, start with a new key.

## Restoring

An export is not a backup of your storage: it has neither the envelopes nor their contexts. Keep your
[backups](security.md) as before.

## What is checked

The tests of the sample open the export with the original `age` 1.4.0 on Linux x64, Windows x64 and macOS arm64 and compare the bytes.
Other systems are **not verified**. The proofs of the `age` project were not verified by us, only the SHA-256 of the archives.
