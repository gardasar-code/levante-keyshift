[Русский](two-ciphers.ru.md) | **English**

# Two layers with different ciphers

A record can be encrypted twice: with keys of two KMSs and with two ciphers. If AES is broken one day, the inner layer stays
sealed, because nothing in it depends on AES. The decision is in
[ADR-019](../architecture/decisions/adr-019-second-data-cipher.md).

You need this only for data that must stay secret even if AES fails. No such weakness is known, and one layer of AES-256-GCM is
enough for most systems.

## Setup

1. Create a Transit key of another type in the second KMS. **Without this step the second cipher protects nothing:** whoever breaks
   AES unwraps the data key of the inner layer and reads the data.

   ```bash
   vault write transit/keys/profile-inner type=chacha20-poly1305 exportable=false allow_plaintext_backup=false
   ```

   The SDK does not know the type of a Transit key and cannot check it. Check it with `vault read transit/keys/profile-inner`.

2. Describe both layers as two policies. `AlgorithmId` 2 is ChaCha20-Poly1305:

   ```json
   "Policies": [
     {
       "Purpose": "profile.email",
       "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" }
     },
     {
       "Purpose": "profile.email.inner",
       "Write": { "ProviderId": "openbao-b", "KeyId": "profile-inner", "AlgorithmId": 2 }
     }
   ]
   ```

3. Encrypt twice and decrypt in the reverse order:

   ```csharp
   var inner = EncryptionContext.Create(tenantId, "profile.email.inner", resourceId);
   var outer = EncryptionContext.Create(tenantId, "profile.email", resourceId);

   var record = await encryptor.EncryptAsync(await encryptor.EncryptAsync(data, inner, ct), outer, ct);

   using var envelope = await encryptor.DecryptAsync(record, outer, ct);
   using var plaintext = await encryptor.DecryptAsync(envelope.Memory, inner, ct);
   ```

Each layer adds a KMS call to every write and read, and if either KMS is unavailable, the record cannot be read.

## Moving to another cipher

The algorithm is a part of the route, so the order is the same as for [another KMS](migration.md#another-kms-or-another-key).
There is one more step at the beginning:

1. Update the SDK **on all instances**. Version `0.1.0-preview.2` and older reject records with algorithm 2 with `UnsupportedFormat`
   and do not start with such a policy.
2. Add the route with the new `AlgorithmId` to `Read`, then make it `Write` and keep the old one in `Read`.
3. Run the migration. It decrypts each record, encrypts it with a new data key and returns `Reencrypted`.

This works for one layer. To change the inner layer of a record encrypted twice, decrypt the outer one, migrate the inner envelope
and encrypt the result again.

## What it does not protect against

- **Access to both KMSs.** The ciphers are intact then, but the attacker comes in as the owner. Keep the servers, tokens and
  administrators separate.
- **A stolen storage of the KMS.** Vault encrypts its own storage with AES-256-GCM, so with AES broken the keys in it are exposed,
  whatever their type is.
- **Recorded traffic to the KMS.** The data key travels inside TLS, which often uses AES too.
- **The application process**, which sees the plaintext.

## Limits

- ChaCha20-Poly1305 is not approved by NIST. If you must use only FIPS-approved algorithms, keep AES.
- The platform must support it: Windows 11 or Windows Server 2022 and newer, Linux with OpenSSL 1.1.0 and newer, or macOS. If the cipher
  does not work there, for example because OpenSSL is in FIPS mode, the application does not start (`LKS5216`).
