[Русский](getting-started.ru.md) | **English**

# Getting started

A console application that writes an encrypted record through Vault and reads it back. It takes about ten minutes. You need the
.NET 10 or 11 SDK and Docker. The commands are for bash; on Windows run them in WSL or Git Bash.

No independent audit has been done. Do not protect production data with the SDK without your own review.

## 1. Vault with a key and a token

Start Vault in development mode. It keeps everything in memory and has a known administrator token, so it is only for your computer:

```bash
docker run -d --name keyshift-vault -p 127.0.0.1:8210:8200 -e VAULT_DEV_ROOT_TOKEN_ID=dev-root hashicorp/vault:2.2.3
```

If it says that the port is in use, replace `8210` here and below. Wait until Vault answers and create the key `profile`, which never
leaves Vault:

```bash
curl -sSf --retry 20 --retry-delay 1 --retry-all-errors -o /dev/null http://127.0.0.1:8210/v1/sys/health
curl -sSf -H "X-Vault-Token: dev-root" -d '{"type":"transit"}' http://127.0.0.1:8210/v1/sys/mounts/transit
curl -sSf -H "X-Vault-Token: dev-root" -o /dev/null -d '{"type":"aes256-gcm96"}' http://127.0.0.1:8210/v1/transit/keys/profile
```

The application gets its own token, which can only wrap and unwrap data keys with this key:

```bash
curl -sSf -H "X-Vault-Token: dev-root" http://127.0.0.1:8210/v1/sys/policies/acl/profile \
  -d '{"policy":"path \"transit/encrypt/profile\" { capabilities = [\"update\"] } path \"transit/decrypt/profile\" { capabilities = [\"update\"] }"}'
curl -sSf -H "X-Vault-Token: dev-root" http://127.0.0.1:8210/v1/auth/token/create \
  -d '{"id":"dev-app","policies":["profile"],"no_default_policy":true,"ttl":"24h"}'
```

While Vault is starting, the first command may print warnings. The last one prints JSON with the token, the others print nothing. If a
command prints an error, look at `docker logs keyshift-vault`.

## 2. The project

```bash
dotnet new console -o KeyshiftStart
cd KeyshiftStart
dotnet add package Levante.Keyshift
dotnet add package Levante.Keyshift.Vault
dotnet add package Microsoft.Extensions.Hosting
(umask 077; printf dev-app > vault-token)
```

The SDK takes the token from a file. Only the user of the application may read it, and it must never get into Git. In production
[Vault Agent](operations/vault.md#token) writes this file.

## 3. Settings

Create `appsettings.json` next to the project file:

```json
{
  "Keyshift": {
    "Policies": [
      { "Purpose": "profile.email", "Write": { "ProviderId": "vault-a", "KeyId": "profile-key" } }
    ]
  },
  "Vault": {
    "Address": "http://127.0.0.1:8210",
    "AllowInsecureHttp": true,
    "TokenFile": "vault-token",
    "Keys": [ { "KeyId": "profile-key", "TransitKeyName": "profile" } ]
  }
}
```

- `Purpose` is the kind of data. The policy says which key protects it, so the code never names a key or a KMS.
- `KeyId` is the name of the key in your application, `TransitKeyName` is its name in Vault.
- `AllowInsecureHttp` is needed only here, because Vault in development mode has no TLS. Never use it with a real Vault.

## 4. The first record

Replace `Program.cs`:

```csharp
using System.Text;
using Levante.Keyshift;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Vault"));

using var host = builder.Build();
await host.StartAsync();
var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();

// The tenant, the kind of data and the record it belongs to. The tenant is random only in this example.
var tenant = Guid.NewGuid();
var context = EncryptionContext.Create(tenant, "profile.email", "profile-1");

var envelope = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes("user@example.com"), context);
Console.WriteLine($"Encrypted: {envelope.Length} bytes. Store them instead of the email.");

using (var email = await encryptor.DecryptAsync(envelope, context))
{
    Console.WriteLine($"Decrypted: {Encoding.UTF8.GetString(email.Span)}");
}

try
{
    var other = EncryptionContext.Create(tenant, "profile.email", "profile-2");
    using var email = await encryptor.DecryptAsync(envelope, other);
}
catch (KeyshiftException exception)
{
    Console.WriteLine($"For another profile: {exception.Code}");
}

await host.StopAsync();
```

Run it from the project folder, where `appsettings.json` and `vault-token` are:

```bash
dotnet run
```

Among the messages of the host you will see:

```text
Encrypted: 205 bytes. Store them instead of the email.
Decrypted: user@example.com
For another profile: ProviderRejected
```

The email was encrypted with a new key made for this record. Vault wrapped that key, and the wrapped key is stored inside the envelope.
Vault never saw the email. The envelope cannot be read as a record of another profile: Vault itself
refuses to unwrap its key, because the key is bound to the context.

Reading needs the same three values, and the envelope does not contain them. In a real application the tenant is a permanent identifier of
the customer, taken from a trusted source and not from the request. With a new random one after a restart the record could not be read.

## 5. Clean up

```bash
docker rm -f keyshift-vault
```

Vault in development mode loses its keys when it stops, and the records written with them can no longer be read.

## What to do next

- [Choose the context](operations/context.md) before the first real write: it cannot be changed later without encrypting again.
- [Set up Vault or OpenBao](operations/vault.md) with TLS, permissions and Vault Agent.
- [Test your application](testing.md) without a KMS.
- [Encrypt existing data](operations/plaintext.md).
- Read [what the SDK does not protect from](operations/security.md).
