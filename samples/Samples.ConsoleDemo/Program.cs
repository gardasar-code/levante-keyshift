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

// Последний источник перекрывает файл. Через него демо изображает смену маршрута оператором.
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
Console.WriteLine($"1. Записано через vault-a, контейнер {envelope.Length} байт.");
await CheckAsync(envelope);

// Оператор меняет маршрут записи. Приложение не перезапускается, код сервиса прежний.
builder.Configuration["Keyshift:Policies:0:Write:ProviderId"] = "openbao-b";
((IConfigurationRoot)builder.Configuration).Reload();
Console.WriteLine("2. Маршрут записи переключён на openbao-b, старая запись читается.");
await CheckAsync(envelope);

var first = await migrator.MigrateAsync(envelope, ProfileService.CreateContext(tenantId, profileId), ct);
Console.WriteLine($"3. Миграция: {first.Action}, данные не перешифрованы.");
await CheckAsync(first.Envelope);

var second = await migrator.MigrateAsync(first.Envelope, ProfileService.CreateContext(tenantId, profileId), ct);
Console.WriteLine($"4. Повторная миграция: {second.Action}.");

await host.StopAsync();
return first.Action == MigrationAction.Rewrapped && second.Action == MigrationAction.Unchanged ? 0 : 1;

async Task CheckAsync(ReadOnlyMemory<byte> value)
{
    if (await profiles.ReadEmailAsync(tenantId, profileId, value, ct) != email)
    {
        throw new InvalidOperationException("Прочитанные данные не совпали с записанными.");
    }
}
