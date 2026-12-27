[Русский](search.ru.md) | **English**

# Search on an encrypted field

Every encryption gives a different result, so a database cannot search an encrypted column or keep it unique. A search index is a second column
of 32 bytes that is the same for equal values. The KMS calculates it with a key that never leaves it. Available since 0.2.0, experimental
(`LKS9003`). Why it works this way: [ADR-029](../architecture/decisions/adr-029-exact-match-search.md).

The index finds **exactly equal** values of one tenant and one purpose. It cannot find a part of a value, a range or an order.

## Decide whether the field is suitable

**The index discloses something that encryption hides:** whoever gets the database sees which records have equal values, without any key.
If they can also add records through the application, they can check a guess: save the value and look for an equal index.

| Field | Use an index? |
|---|---|
| Email, account number with a random part: many variants, each occurs once or a few times | Yes |
| Status, sex, blood group, city: few variants | **No.** The frequencies give the values away |
| Phone number, date of birth, card or document number: a short list to go through | Only if the token with the `hmac` permission cannot get into the same hands as the database. With both, all ten-digit numbers take hours |
| Several related fields of one record, such as a city and a postal code | No. Together they are easier to recognize |

If the search can use an identifier that is not secret, no index is needed.

## 1. Create a key

A separate key for each index, not the one that encrypts the data. In Transit it has its own type, which cannot encrypt:

```bash
vault write transit/keys/profile-email-index type=hmac key_size=32 exportable=false allow_plaintext_backup=false
```

The application needs one more permission:

```hcl
path "transit/hmac/profile-email-index" { capabilities = ["update"] }
```

- **Do not raise `min_decryption_version` or `min_encryption_version` of this key.** The adapter always uses version 1, so `rotate`
  changes nothing, but without version 1 writes and searches stop. A new key is a [separate procedure](#replacing-the-key).
- Include the key in the backup of the KMS. If it is lost, the data stays readable, but every index has to be built again.

## 2. Describe the index in the policy

```json
{
  "Purpose": "profile.email",
  "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" },
  "Indexes": [ { "Name": "v1", "ProviderId": "vault-a", "KeyId": "email-index" } ]
}
```

**Add `Indexes` only when every instance runs 0.2.0 or later,** and remove it before going back: 0.1.0 does not accept such a policy.

Add the pair `email-index` and `profile-email-index` to `Keys` of the adapter. In `KeyTemplate` mode the index key must contain
`{tenant}` too: `email-index-{tenant}`. Otherwise deleting the keys of one tenant would leave a way to check guesses about its data.

At startup the SDK refuses an index whose key is also used by a route or by another index (`LKS5223`). The same key
under another name is refused too (`LKS5224`): with an equal `TransitKeyName`, or in another provider with the same `Address`, `Namespace` and
`Mount`. **One server under two host names is not detected,** nor is a `Namespace` that the server ignores, as Vault without Enterprise does: give the index key its own `TransitKeyName` in every provider.

Do not change `KeyId` under the same `Name`, or `TransitKeyName` under the same `KeyId`: stored indexes would no longer be found, without an
error. [Replace the key](#replacing-the-key) instead.

## 3. Write and search

```csharp
#pragma warning disable LKS9003 // The API is experimental.

// The only place that decides which emails are equal.
static string Normalize(string email) => email.Trim().Normalize(NormalizationForm.FormC).ToLowerInvariant();

var context = SearchIndexContext.Create(tenantId, "profile.email", "v1");
byte[] index = await indexer.ComputeStringAsync(Normalize(email), context, ct);
```

`indexer` is `ISearchIndexer` from the container. `ComputeAsync` takes bytes, `ComputeBatchAsync` up to 128 values with one request for each key.

```sql
ALTER TABLE profiles ADD COLUMN email_index bytea;
CREATE UNIQUE INDEX CONCURRENTLY profiles_email ON profiles (tenant_id, email_index);

INSERT INTO profiles (id, tenant_id, revision, email, email_index) VALUES ($1, $2, 1, $3, $4);
SELECT id, revision, email FROM profiles WHERE tenant_id = $1 AND email_index = $2;
```

- **Use one normalization function for writing and for searching.** The SDK changes nothing in the value. If the functions differ, the search finds
  nothing and a duplicate is saved, without any error. Test the function on fixed values. Changing it later needs the [same steps as a new key](#replacing-the-key) and both functions.
- **Save the envelope and the index in one statement.** Otherwise the index may belong to another value.
- **If the calculation fails, do not save the record and do not search.** A record without an index cannot be found, and PostgreSQL allows
  many `NULL` in a unique index.
- **After a search, decrypt the record and compare the value.** The index is not authenticated: whoever can change the database can put the
  index of one record on another.
- **If the field is empty, store `NULL` and do not calculate an index.** An empty value has an index too, so all such records would be equal.
- **Store all 32 bytes.** With a shortened index different values collide, and a unique index refuses them.
- **Do not log the index** and do not give it to the outside: it is the same for equal values.

For records that already exist, add the column, release a version that writes it, and then fill it with the pass from the next section.
Create the unique index after that, and only then start to search by the column: a record that is not filled yet is not found. Until then the
database does not refuse duplicates, and existing ones make the creation fail.

A write takes one more call to the KMS, and so does a search. While the KMS is unavailable, the search does not work, just as reading does not.

## Replacing the key

An index cannot be moved to another key without the value, so every record is decrypted. The steps are the same for a new key and another KMS.
The old index keeps emails unique until the new one takes over.

**A new normalization function needs the same steps and both functions.** Until step 4 the old column is written and searched with the old
function, the new column with the new one. After a search compare the values with the function of the column you searched. Values that become
equal only under the new rule are not refused until the new unique index exists: its creation fails on them, and you decide which record stays.

| Step | What the application writes | Where it searches |
|---|---|---|
| 0. Before | old | old |
| 1. A column and a release | old and new | old |
| 2. A pass over the table, then a unique index | old and new | old |
| 3. A release | old and new | new |
| 4. Drop the old unique index, a release, then delete the old column and key | new | new |

**1.** Create the key, in `KeyTemplate` mode for every tenant, give the application `hmac` on it and add it to `Keys` of the adapter. Add it to the policy as `v2`, with the old one still there. Add a column **without a unique
index** and release a version that writes both columns.

**2.** Wait until **no instance of the previous version is left**. Then go over the whole table: decrypt, calculate the new index, compare it with the
stored one and save if it differs.

> **Do not look only for `NULL`.** During the release an instance of the previous version could change an email that already had both indexes. It
> updated only the old one, so the new one has a value, but the wrong one. Such a record would not be found after step 3.

```sql
UPDATE profiles SET email_index_v2 = $3 WHERE id = $1 AND revision = $2;
```

The condition on `revision` protects a newer email. Every change of the email must increase it, also in the previous version. If zero rows are
updated, the next pass reads the record again. Repeat until a pass finds no difference, and only then create the unique index:

```sql
CREATE UNIQUE INDEX CONCURRENTLY profiles_email_v2 ON profiles (tenant_id, email_index_v2);
```

Earlier it would get in the way: a stale value could refuse an email that is free. If the command fails, it leaves an invalid index: delete it,
find the cause and repeat.

**3.** Release a version that searches by the new column and still writes both. Until step 4 you can return to searching by the old
one. If you return to a version that writes only the old column, drop the new unique index and later repeat step 2 in full: the new column is
stale again.

**4.** When every instance searches by the new column, drop the old unique index:

```sql
DROP INDEX CONCURRENTLY profiles_email;
```

The new one already keeps emails unique, and the old one would refuse free emails, because the next version leaves old values in its column. If
the old column is `NOT NULL`, remove that too. Then release a version that writes only the new column. When no instance uses the old one,
delete the column, the index from the policy and the key in the KMS. **While the old key exists, the old indexes in backups can still be guessed with it.**

The whole procedure as code, with the pass: [Samples.SearchDemo](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.SearchDemo/ProfileDirectory.cs). The same code is tested on PostgreSQL with instances
of neighboring steps writing at the same time.

## Deleting a tenant

Delete its index key together with the data key. After that nobody can calculate the index of a guess. The indexes that stay in backups still
show which records were equal.

## Tests

`InMemoryKeyWrappingProvider` calculates indexes too: add a second key with `AddKey` and `Indexes` to the policy. Check in your tests that:

- a value is found in another case and with other spaces, if your normalization allows them;
- a duplicate is refused by the database;
- a value of another tenant is not found.

If you write an adapter, implement `IIndexKeyProvider`, declare `ProviderCapabilities.SearchIndex` and call
`KeyWrappingProviderContract.VerifySearchIndexAsync`. It checks above all that a rotation in the KMS does not change the indexes.
`GetKeyAddresses` returns the full address of a key, and the core uses it to find one key under two names (`LKS5224`). If the adapter cannot tell the
address, return an empty list: then only the names are compared.
