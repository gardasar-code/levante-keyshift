using Levante.Keyshift;
using Levante.Keyshift.Samples.ConsoleDemo;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

// The last source overrides the file. The demo uses it to simulate an operator changing the route.
builder.Configuration.AddInMemoryCollection();
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
foreach (var provider in builder.Configuration.GetSection("Providers").GetChildren())
{
    builder.Services.AddKeyshiftVaultTransit(provider.Key, provider);
}

builder.Services.AddSingleton<ProfileService>();
using var host = builder.Build();
await host.StartAsync();

var ct = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
var profiles = host.Services.GetRequiredService<ProfileService>();
var migrator = host.Services.GetRequiredService<IEnvelopeMigrator>();
var tenantId = Guid.NewGuid();
const string profileId = "profile-1";
const string email = "user@example.invalid";

var envelope = await profiles.ProtectEmailAsync(tenantId, profileId, email, ct);
Console.WriteLine($"1. Written via vault-a, envelope of {envelope.Length} bytes.");
await CheckAsync(envelope);

// The operator changes the write route. The application is not restarted, the service code is unchanged.
builder.Configuration["Keyshift:Policies:0:Write:ProviderId"] = "openbao-b";
((IConfigurationRoot)builder.Configuration).Reload();
Console.WriteLine("2. Write route switched to openbao-b, the old record is still readable.");
await CheckAsync(envelope);

var first = await migrator.MigrateAsync(envelope, ProfileService.CreateContext(tenantId, profileId), ct);
Console.WriteLine($"3. Migration: {first.Action}, data not re-encrypted.");
await CheckAsync(first.Envelope);

var second = await migrator.MigrateAsync(first.Envelope, ProfileService.CreateContext(tenantId, profileId), ct);
Console.WriteLine($"4. Repeated migration: {second.Action}.");

await host.StopAsync();
return first.Action == MigrationAction.Rewrapped && second.Action == MigrationAction.Unchanged ? 0 : 1;

async Task CheckAsync(ReadOnlyMemory<byte> value)
{
    if (await profiles.ReadEmailAsync(tenantId, profileId, value, ct) != email)
    {
        throw new InvalidOperationException("The data read does not match the data written.");
    }
}
