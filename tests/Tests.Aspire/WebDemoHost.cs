using System.Collections.Concurrent;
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
using Microsoft.Extensions.Options;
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
            new("KmsHealth:FailureCacheDuration", "00:00:00"),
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

    public async Task<MigrationPass> RunPassAsync(CancellationToken ct)
    {
        var pass = await _app.Services.GetRequiredService<ProfileMigrationJob>().RunPassAsync(ct);
        Assert.NotNull(pass);
        return pass;
    }

    /// <summary>One more job of the same application with a clock and pauses of its own, like in another instance.</summary>
    public ProfileMigrationJob CreateJob(TimeProvider time, int batchSize = EnvelopeBatch.MaxCount) =>
        ActivatorUtilities.CreateInstance<ProfileMigrationJob>(
            _app.Services, time, Options.Create(new MigrationJobOptions { BatchSize = batchSize }));

    /// <summary>Waits until the log has the given number of messages that start with the text.</summary>
    public async Task WaitForLogAsync(string text, int count, CancellationToken ct)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(1));
        while (CountLog(text) < count)
        {
            if (timeout.IsCancellationRequested)
            {
                Assert.Fail($"No '{text}' in the log:\n{string.Join('\n', Log.GetSnapshot().Select(static x => $"{x.Timestamp:HH:mm:ss.fff} {x}"))}");
            }

            await Task.Delay(TimeSpan.FromMilliseconds(20), ct);
        }
    }

    public int CountLog(string text) =>
        Log.GetSnapshot().Count(x => x.Message.StartsWith(text, StringComparison.Ordinal));

    /// <summary>A real outage, but only of the database of this test.</summary>
    public async Task SetDatabaseAvailableAsync(NpgsqlDataSource server, bool isAvailable, CancellationToken ct)
    {
        var name = new NpgsqlConnectionStringBuilder(Database.ConnectionString).Database!;
        await using var command = server.CreateCommand($"ALTER DATABASE {name} ALLOW_CONNECTIONS {isAvailable}");
        await command.ExecuteNonQueryAsync(ct);
        if (!isAvailable)
        {
            await using var terminate = server.CreateCommand(
                "SELECT count(pg_terminate_backend(pid, 10000)) FROM pg_stat_activity WHERE datname = $1");
            terminate.Parameters.Add(new() { Value = name });
            await terminate.ExecuteScalarAsync(ct);
        }
    }

    /// <summary>Breaks the session that holds the lock of the migration job, as a firewall or a failover would.</summary>
    public async Task BreakLockSessionAsync(CancellationToken ct)
    {
        await using var command = Database.CreateCommand(
            """
            SELECT count(pg_terminate_backend(l.pid, 10000)) FROM pg_locks l JOIN pg_database d ON d.oid = l.database
            WHERE l.locktype = 'advisory' AND d.datname = current_database()
            """);
        Assert.Equal(1L, await command.ExecuteScalarAsync(ct));
    }

    public async Task DeleteAsync(Guid id, CancellationToken ct)
    {
        await using var command = Database.CreateCommand("DELETE FROM profiles WHERE id = $1");
        command.Parameters.Add(new() { Value = id });
        Assert.Equal(1, await command.ExecuteNonQueryAsync(ct));
    }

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

/// <summary>Records every pause and shortens it to at most half a second. The time itself is real.</summary>
internal sealed class ShorteningTimeProvider : TimeProvider
{
    public ConcurrentQueue<TimeSpan> Delays { get; } = [];

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        Delays.Enqueue(dueTime);
        var shortened = TimeSpan.FromMilliseconds(Math.Min(dueTime.TotalMilliseconds, 500));
        return System.CreateTimer(callback, state, shortened, period);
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
