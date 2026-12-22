using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using Levante.Keyshift;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

const string email = "user@example.invalid";
Type[] packages = [typeof(IEnvelopeEncryptor), typeof(IKeyWrappingProvider), typeof(VaultTransitOptions), typeof(InMemoryKeyWrappingProvider)];
foreach (var assembly in packages.Select(static x => x.Assembly).Distinct())
{
    var version = assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
    Console.WriteLine($"{assembly.GetName().Name} {version}");
}

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

// The last source overrides the file. The demo uses it to simulate an operator changing the route.
builder.Configuration.AddInMemoryCollection();
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));

// In-memory KMSs replace real ones, for tests only. With Vault: AddKeyshiftVaultTransit("vault-a", section).
foreach (var id in new[] { "kms-a", "kms-b" })
{
    builder.Services.AddSingleton<IKeyWrappingProvider>(
        new InMemoryKeyWrappingProvider(id).AddKey("profile-key", RandomNumberGenerator.GetBytes(32)));
}

using var host = builder.Build();
await host.StartAsync();
var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
var migrator = host.Services.GetRequiredService<IEnvelopeMigrator>();
var context = EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1");

var envelope = await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), context);
await CheckAsync(envelope);
Console.WriteLine($"1. Written via kms-a and read, envelope of {envelope.Length} bytes.");

builder.Configuration["Keyshift:Policies:0:Write:ProviderId"] = "kms-b";
((IConfigurationRoot)builder.Configuration).Reload();
await CheckAsync(envelope);
Console.WriteLine("2. Write route switched to kms-b, the old record is still readable.");

var first = await migrator.MigrateAsync(envelope, context);
await CheckAsync(first.Envelope);
Console.WriteLine($"3. Migration: {first.Action}, the record is readable.");

var second = await migrator.MigrateAsync(first.Envelope, context);
Console.WriteLine($"4. Repeated migration: {second.Action}.");

await host.StopAsync();
return first.Action == MigrationAction.Rewrapped && second.Action == MigrationAction.Unchanged ? 0 : 1;

async Task CheckAsync(ReadOnlyMemory<byte> value)
{
    using var plaintext = await encryptor.DecryptAsync(value, context);
    if (Encoding.UTF8.GetString(plaintext.Span) != email)
    {
        throw new InvalidOperationException("The data read does not match the data written.");
    }
}
