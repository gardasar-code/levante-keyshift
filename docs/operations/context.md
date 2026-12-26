[Русский](context.ru.md) | **English**

# Choosing the context

`EncryptionContext` ties a record to its place: a record can be read only with the same three values it was written with.
**They cannot be changed later without encrypting the record again**, so choose them before the first write.

| Value | What to use | What not to use |
|---|---|---|
| `TenantId` | A permanent identifier of the customer or organization | Anything that arrives in a request without a check |
| `Purpose` | The kind of data, `profile.email`. It selects the policy | A name of a table, class or service that may be renamed |
| `ResourceId` | A permanent identifier of the record, usually its primary key | An email, a login, a file name or a position in a list |

- The context must be known both when writing and when reading. If the database creates the record id, get the id before encryption.
- The values are not secret: the tenant and the record id are usually stored next to the record. They are not written into the
  container, so losing them means losing the data. The exception is a key per tenant (`KeyTemplate`): its name contains the `TenantId`.
- Strings are compared byte by byte. `Order-1` and `order-1` are different, and so are two forms of the same `é`.
- Two fields of one record need different purposes. Otherwise one of them can be put in place of the other unnoticed.

## Without tenants

Generate one random `Guid` for the application and keep it as a constant in the code. `Guid.Empty` is rejected so that a forgotten
tenant is noticed.

```csharp
// Part of every record. Never change it.
private static readonly Guid Application = Guid.Parse("a value from Guid.NewGuid()");
```

Use different values for different applications and environments: then a record of one is not accepted by another. If you copy
production data to a test environment on purpose, that environment needs the production value.

If tenants appear later, existing records keep the old value until they are encrypted again.

## Tenants with string identifiers

The best way is a column of type `Guid` in the table of tenants, filled once when the tenant is created. Renaming the tenant then changes
nothing.

If there is no such table, calculate the `Guid` from the string:

```csharp
// Part of every record. Never change the constant or the rule.
private const string Namespace = "a random string of the application";

// Rejects a damaged string instead of replacing its characters.
private static readonly UTF8Encoding Strict = new(false, throwOnInvalidBytes: true);

public static Guid CreateTenantId(string tenant) =>
    new(SHA256.HashData(Strict.GetBytes($"{Namespace}:{tenant}")).AsSpan(0, 16), bigEndian: true);
```

- The string itself must be permanent. Bring it to one form first, for example with `ToLowerInvariant()` and `Normalize()`,
  and never change that rule. `ToLower()` depends on the language of the server.
- The rule is part of your data: without it, records cannot be read. Write a test with a fixed expected value.
- Do not use `string.GetHashCode()`: it differs from process to process.

## If the context has to change

Decrypt the record with the old context, encrypt it with the new one, and save it with a check of the revision, as in
[migration](migration.md#background-job). `IEnvelopeMigrator` does not do this: it moves a record within the same context.
