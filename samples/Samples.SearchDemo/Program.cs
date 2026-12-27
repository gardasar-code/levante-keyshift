using Levante.Keyshift;
using Levante.Keyshift.Samples.SearchDemo;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Providers:vault-a"));
using var host = builder.Build();
await host.StartAsync();

var ct = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
await using var database = NpgsqlDataSource.Create(builder.Configuration.GetConnectionString("search")!);
await ProfileDirectory.CreateTableAsync(database, ct);
var (tenant, otherTenant) = (Guid.NewGuid(), Guid.NewGuid());

var profiles = At(IndexStage.First);
var id = await profiles.AddAsync(tenant, "User@example.invalid", ct);
await profiles.AddAsync(tenant, "second@example.invalid", ct);
Require(await profiles.FindAsync(tenant, " user@EXAMPLE.invalid", ct) is { } found && found.Id == id, "The profile was not found.");
Require(await profiles.FindAsync(otherTenant, "user@example.invalid", ct) is null, "A profile of another tenant was found.");
Console.WriteLine("1. The profile is found by its encrypted email, but not from another tenant.");

Require(await profiles.AddAsync(tenant, "user@example.invalid", ct) is null, "A duplicate was saved.");
Require(await profiles.AddAsync(otherTenant, "user@example.invalid", ct) is not null, "Tenants share the unique index.");
Console.WriteLine("2. PostgreSQL refused a second profile with the same email.");

// Between these steps a real application is released again, and all its instances are replaced. See docs/operations/search.md.
await ProfileDirectory.AddSecondColumnAsync(database, ct);
profiles = At(IndexStage.Both);
Require(await profiles.AddAsync(tenant, "third@example.invalid", ct) is not null, "The profile was not saved.");
var passes = 1;
while (await profiles.RebuildAsync(ct) > 0)
{
    passes++;
}

await ProfileDirectory.CreateSecondIndexAsync(database, ct);
Console.WriteLine($"3. The index has a new key, passes over the table: {passes}.");

profiles = At(IndexStage.Switched);
Require((await profiles.FindAsync(tenant, "third@example.invalid", ct)) is not null, "The new index does not find the profile.");
await ProfileDirectory.DropFirstIndexAsync(database, ct);

profiles = At(IndexStage.Second);
await ProfileDirectory.DropFirstColumnAsync(database, ct);
Require((await profiles.FindAsync(tenant, "user@example.invalid", ct))?.Id == id, "The profile was lost.");
Require(await profiles.AddAsync(tenant, "user@example.invalid", ct) is null, "A duplicate was saved with the new key.");
Console.WriteLine("4. The old index is deleted. The search and the uniqueness still work.");

await host.StopAsync();

ProfileDirectory At(IndexStage stage) => new(
    database,
    host.Services.GetRequiredService<IEnvelopeEncryptor>(),
    host.Services.GetRequiredService<ISearchIndexer>(),
    stage);

static void Require(bool condition, string error)
{
    if (!condition)
    {
        throw new InvalidOperationException(error);
    }
}
