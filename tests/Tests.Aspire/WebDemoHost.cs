using System.Net.Http.Headers;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Samples.WebDemo;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;
using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>
/// The web demo with its own appsettings.json on a real port, but in the test process: the test controls the routes, the
/// permissions and the moment of a concurrent write. It has its own keys and its own database on the stand servers.
/// </summary>
internal sealed class WebDemoHost : IAsyncDisposable
{
    private readonly WebApplication _app;

    private WebDemoHost(
        WebApplication app, TransitRole vault, TransitRole openBao, NpgsqlDataSource database, HttpClient[] clients)
    {
        _app = app;
        Vault = vault;
        OpenBao = openBao;
        Database = database;
        (TenantA, TenantB, Anonymous) = (clients[0], clients[1], clients[2]);
    }

    /// <summary>Key behind the provider <c>vault-a</c>, the write route at the start.</summary>
    public TransitRole Vault { get; }

    /// <summary>Key behind the provider <c>openbao-b</c>.</summary>
    public TransitRole OpenBao { get; }

    public NpgsqlDataSource Database { get; }

    public HttpClient TenantA { get; }

    public HttpClient TenantB { get; }

    public HttpClient Anonymous { get; }

    public FakeLogCollector Log => _app.Services.GetFakeLogCollector();

    public HookedMigrator Migrator => (HookedMigrator)_app.Services.GetRequiredService<IEnvelopeMigrator>();

    /// <summary>The background job is off, a test runs its passes itself. Settings of the caller come last and win.</summary>
    public static async Task<WebDemoHost> StartAsync(
        StandFixture stand, CancellationToken ct, params (string Key, string Value)[] settings)
    {
        var vault = await TransitRole.CreateAsync(stand, "vault", ct);
        var openBao = await TransitRole.CreateAsync(stand, "openbao", ct);
        var connectionString = await stand.CreateDatabaseAsync(ct);
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = "Development",
            ContentRootPath = AppContext.BaseDirectory,
        });
        builder.WebHost.UseUrls("http://127.0.0.1:0");
        builder.Logging.ClearProviders().AddFakeLogging();
        builder.Configuration.AddInMemoryCollection(
        [
            new("ConnectionStrings:profiles", connectionString),
            new("Migration:Enabled", "false"),
            new("KmsHealth:CacheDuration", "00:00:00"),
            .. Provider(stand, "vault-a", vault),
            .. Provider(stand, "openbao-b", openBao),
        ]);
        var tokens = new[] { Guid.NewGuid().ToString("N"), Guid.NewGuid().ToString("N") };
        foreach (var (index, token) in tokens.Index())
        {
            var file = Path.Combine(stand.RuntimeDirectory, "web-tests", $"{token}.token");
            await TransitAdmin.WriteTokenFileAsync(file, token, ct);
            builder.Configuration[$"DevelopmentTokens:{index}:TenantId"] = Guid.NewGuid().ToString();
            builder.Configuration[$"DevelopmentTokens:{index}:TokenFile"] = file;
        }

        builder.Configuration.AddInMemoryCollection(settings.Select(static x => KeyValuePair.Create(x.Key, (string?)x.Value)));
        builder.AddWebDemo();
        HookedMigrator.Decorate(builder.Services);

        var app = builder.Build();
        app.UseWebDemo();
        await app.Services.GetRequiredService<ProfileRepository>().CreateTableAsync(ct);
        await app.StartAsync(ct);
        return new WebDemoHost(
            app, vault, openBao, NpgsqlDataSource.Create(connectionString),
            [CreateClient(app, tokens[0]), CreateClient(app, tokens[1]), CreateClient(app, token: null)]);
    }

    /// <summary>What an operator does in step 2 of docs/operations/migration.md, for the data and for the health check.</summary>
    public void SwitchWriteRoute(string providerId)
    {
        _app.Configuration["Keyshift:Policies:0:Write:ProviderId"] = providerId;
        _app.Configuration["Keyshift:Policies:1:Write:ProviderId"] = providerId;
        ((IConfigurationRoot)_app.Configuration).Reload();
    }

    public Task<MigrationPass> RunPassAsync(CancellationToken ct) =>
        _app.Services.GetRequiredService<ProfileMigrationJob>().RunPassAsync(ct);

    public async Task<byte[]> ReadEnvelopeAsync(Guid id, CancellationToken ct)
    {
        await using var command = Database.CreateCommand("SELECT email_envelope FROM profiles WHERE id = $1");
        command.Parameters.Add(new() { Value = id });
        return (byte[])(await command.ExecuteScalarAsync(ct))!;
    }

    /// <summary>Flips the last byte, which belongs to the authenticated part of the envelope.</summary>
    public async Task DamageAsync(Guid id, CancellationToken ct)
    {
        await using var command = Database.CreateCommand(
            """
            UPDATE profiles SET email_envelope = set_byte(
                email_envelope, length(email_envelope) - 1, get_byte(email_envelope, length(email_envelope) - 1) # 1)
            WHERE id = $1
            """);
        command.Parameters.Add(new() { Value = id });
        Assert.Equal(1, await command.ExecuteNonQueryAsync(ct));
    }

    public async ValueTask DisposeAsync()
    {
        TenantA.Dispose();
        TenantB.Dispose();
        Anonymous.Dispose();
        await _app.DisposeAsync();
        await Database.DisposeAsync();
        Vault.Dispose();
        OpenBao.Dispose();
    }

    private static KeyValuePair<string, string?>[] Provider(StandFixture stand, string providerId, TransitRole role) =>
    [
        new($"Providers:{providerId}:Address", stand.GetAddress(role.Server).ToString()),
        new($"Providers:{providerId}:CaCertificateFile", stand.CaCertificateFile),
        new($"Providers:{providerId}:CertificateRevocationMode", "NoCheck"),
        new($"Providers:{providerId}:TokenFile", role.TokenFile),
        new($"Providers:{providerId}:Keys:0:TransitKeyName", role.KeyName),
    ];

    private static HttpClient CreateClient(WebApplication app, string? token)
    {
        var address = ((IApplicationBuilder)app).ServerFeatures.Get<IServerAddressesFeature>()!.Addresses.Single();
        var client = new HttpClient { BaseAddress = new Uri(address) };
        client.DefaultRequestHeaders.Authorization = token is null ? null : new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}

/// <summary>The real migrator with a hook between the answer of the KMS and the save, where a race happens.</summary>
internal sealed class HookedMigrator(IEnvelopeMigrator inner) : IEnvelopeMigrator
{
    public Func<IReadOnlyList<MigrateItemResult>, Task<IReadOnlyList<MigrateItemResult>>> AfterBatch { get; set; } =
        Task.FromResult;

    /// <summary>Sizes of the batches in the order of the calls.</summary>
    public List<int> Batches { get; } = [];

    public static void Decorate(IServiceCollection services)
    {
        var original = services.Single(static x => x.ServiceType == typeof(IEnvelopeMigrator)).ImplementationType!;
        services.AddSingleton<IEnvelopeMigrator>(
            x => new HookedMigrator((IEnvelopeMigrator)ActivatorUtilities.CreateInstance(x, original)));
    }

    public Task<MigrationResult> MigrateAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default) =>
        inner.MigrateAsync(envelope, context, cancellationToken);

    public async Task<IReadOnlyList<MigrateItemResult>> MigrateBatchAsync(
        IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default)
    {
        Batches.Add(items.Count);
        return await AfterBatch(await inner.MigrateBatchAsync(items, cancellationToken));
    }
}
