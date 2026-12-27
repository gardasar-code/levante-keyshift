using Levante.Keyshift.Samples.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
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

builder.Services.AddKeyshiftEntityFrameworkCore();
builder.Services.AddDbContextFactory<ProfileContext>(
    x => x.UseNpgsql(builder.Configuration.GetConnectionString("entities"), static y => y.EnableRetryOnFailure()));
builder.Services.AddSingleton<ProfileService>();
builder.Services.AddSingleton<ProfileMigrationJob>();
using var host = builder.Build();
await host.StartAsync();

var ct = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
await using (var db = await host.Services.GetRequiredService<IDbContextFactory<ProfileContext>>().CreateDbContextAsync(ct))
{
    // A real application uses migrations: dotnet ef sees everything that is set in the model.
    await db.Database.EnsureCreatedAsync(ct);
}

var profiles = host.Services.GetRequiredService<ProfileService>();
var job = host.Services.GetRequiredService<ProfileMigrationJob>();
var tenantId = Guid.NewGuid();
var people = Enumerable.Range(0, 200).Select(static x => (Name: $"user-{x:D3}", Email: $"user-{x}@example.invalid")).ToList();

await profiles.AddAsync(tenantId, people, ct);
Console.WriteLine($"1. {people.Count} profiles saved via vault-a.");
await CheckAsync();

// The operator changes the write route. The application is not restarted.
builder.Configuration["Keyshift:Policies:0:Write:ProviderId"] = "openbao-b";
((IConfigurationRoot)builder.Configuration).Reload();
var first = await job.RunPassAsync(ct);
Console.WriteLine($"2. Write route switched to openbao-b, {first} profiles moved.");
await CheckAsync();

var second = await job.RunPassAsync(ct);
Console.WriteLine($"3. Repeated pass: {second} profiles moved.");

await host.StopAsync();
return first >= people.Count && second == 0 ? 0 : 1;

async Task CheckAsync()
{
    var read = new List<(Guid Id, string Name, string? Email)>();
    while (await profiles.ReadPageAsync(tenantId, read.LastOrDefault().Id, count: 100, ct) is { Count: > 0 } page)
    {
        read.AddRange(page);
    }

    if (!read.Select(static x => (x.Name, x.Email!)).Order().SequenceEqual(people))
    {
        throw new InvalidOperationException("The data read does not match the data written.");
    }
}
