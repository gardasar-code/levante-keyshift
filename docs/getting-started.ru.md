**Русский** | [English](getting-started.md)

# Начало работы

Консольное приложение, которое записывает зашифрованную запись через Vault и читает её обратно. Это займёт около десяти минут. Нужны
SDK .NET 10 или 11 и Docker. Команды написаны для bash, в Windows выполняйте их в WSL или Git Bash.

Независимого аудита не было. Не защищайте этим SDK рабочие данные без собственной проверки.

## 1. Vault с ключом и токеном

Запустите Vault в режиме разработки. Он держит всё в памяти, а токен администратора известен заранее, поэтому годится только для вашего
компьютера:

```bash
docker run -d --name keyshift-vault -p 127.0.0.1:8210:8200 -e VAULT_DEV_ROOT_TOKEN_ID=dev-root hashicorp/vault:2.2.3
```

Через несколько секунд создайте ключ `profile`, который никогда не покидает Vault:

```bash
curl -sf -H "X-Vault-Token: dev-root" -d '{"type":"transit"}' http://127.0.0.1:8210/v1/sys/mounts/transit
curl -sf -H "X-Vault-Token: dev-root" -d '{"type":"aes256-gcm96"}' http://127.0.0.1:8210/v1/transit/keys/profile
```

Приложение получает собственный токен. С ним можно только оборачивать и разворачивать ключи данных этим ключом:

```bash
curl -sf -H "X-Vault-Token: dev-root" http://127.0.0.1:8210/v1/sys/policies/acl/profile \
  -d '{"policy":"path \"transit/encrypt/profile\" { capabilities = [\"update\"] } path \"transit/decrypt/profile\" { capabilities = [\"update\"] }"}'
curl -sf -H "X-Vault-Token: dev-root" http://127.0.0.1:8210/v1/auth/token/create \
  -d '{"id":"dev-app","policies":["profile"],"ttl":"24h"}'
```

## 2. Проект

```bash
dotnet new console -o KeyshiftStart
cd KeyshiftStart
dotnet add package Levante.Keyshift
dotnet add package Levante.Keyshift.Vault
dotnet add package Microsoft.Extensions.Hosting
printf dev-app > vault-token
```

SDK берёт токен из файла. В рабочей среде его записывает [Vault Agent](operations/vault.ru.md#токен).

## 3. Настройки

Создайте `appsettings.json` рядом с файлом проекта:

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

- `Purpose` — вид данных. Каким ключом их защищать, решает политика, поэтому код не называет ни ключ, ни KMS.
- `KeyId` — имя ключа в вашем приложении, `TransitKeyName` — его имя в Vault.
- `AllowInsecureHttp` нужен только здесь: в режиме разработки у Vault нет TLS. С настоящим Vault его не используйте.

## 4. Первая запись

Замените `Program.cs`:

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

// Арендатор, вид данных и запись, к которой они относятся.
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

```bash
dotnet run
```

Среди сообщений хоста вы увидите:

```text
Encrypted: 205 bytes. Store them instead of the email.
Decrypted: user@example.com
For another profile: ProviderRejected
```

Адрес почты зашифрован новым ключом, созданным для этой записи. Vault обернул этот ключ, и обёрнутый ключ хранится внутри контейнера.
Сам адрес Vault не видел. Прочитать контейнер как запись другого профиля нельзя: Vault откажется развернуть ключ, потому что ключ привязан
к контексту.

## 5. Уборка

```bash
docker rm -f keyshift-vault
```

Vault в режиме разработки теряет ключи при остановке, и записи, сделанные с ними, больше не прочитать.

## Что дальше

- [Выберите контекст](operations/context.ru.md) до первой настоящей записи: потом его не изменить без нового шифрования.
- [Настройте Vault или OpenBao](operations/vault.ru.md) с TLS, правами и Vault Agent.
- [Тестируйте приложение](testing.ru.md) без KMS.
- [Зашифруйте существующие данные](operations/plaintext.ru.md).
- Прочитайте, [от чего SDK не защищает](operations/security.ru.md).
