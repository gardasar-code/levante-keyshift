using Aspire.Hosting;
using Aspire.Hosting.ApplicationModel;
using Aspire.Hosting.Testing;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Tests.Aspire;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Npgsql;

[assembly: AssemblyFixture(typeof(StandFixture))]

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>
/// One stand per assembly: Vault, OpenBao, their Agents, PostgreSQL and both demos from the samples, plus two more servers for
/// the migration tests, and two with an audit log. Each test creates its own keys, tokens and records.
/// </summary>
public sealed class StandFixture : IAsyncLifetime
{
    private const string DatabaseServerName = "postgres";
    private const string AuditLogName = "audit.log";
    private const string AuditMount = "/audit";

    private const string AuditConfig = $$"""
        audit "file" "file" {
          options {
            file_path = "{{AuditMount}}/{{AuditLogName}}"
            mode      = "0644"
          }
        }
        """;

    private static readonly TimeSpan StartTimeout = TimeSpan.FromMinutes(3);

    private readonly DirectoryInfo _runtime = Directory.CreateTempSubdirectory("keyshift-stand-");
    private DistributedApplication? _app;
    private NpgsqlDataSource? _database;

    /// <summary>
    /// The default database of the stand server, with the table from <see cref="RecordStore"/>. The web demo has its own one.
    /// </summary>
    internal NpgsqlDataSource Database => _database!;

    internal DistributedApplication App => _app!;

    internal string RuntimeDirectory => _runtime.FullName;

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(StartTimeout);
        var builder = await DistributedApplicationTestingBuilder.CreateAsync<TransitServerResource>(
            [$"--Stand:RuntimeDirectory={_runtime.FullName}"], timeout.Token);

        // Dev-mode servers print the root token, so their log must not get into CI output.
        builder.Services.AddLogging(static logging => logging.AddFilter(
            static (category, level) => level >= LogLevel.Warning
                && !(category?.Contains(".Resources.", StringComparison.Ordinal) ?? false)));
        AddTestResources(builder);
        _app = await builder.BuildAsync(timeout.Token);
        await _app.StartAsync(timeout.Token);
        await Task.WhenAll(
            _app.ResourceNotifications.WaitForResourceHealthyAsync("vault", timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync("openbao", timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync(GetSourceName("vault"), timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync(GetSourceName("openbao"), timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync(GetAuditedName("vault"), timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync(GetAuditedName("openbao"), timeout.Token),
            ConnectDatabaseAsync(timeout.Token));
        using var admin = await CreateAdminAsync(GetAuditedName("vault"), timeout.Token);
        await admin.EnableFileAuditAsync($"{AuditMount}/{AuditLogName}", timeout.Token);
    }

    public async ValueTask DisposeAsync()
    {
        if (_database is not null)
        {
            await _database.DisposeAsync();
        }

        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        _runtime.Delete(recursive: true);
    }

    /// <summary>The stand CA certificate that signs the server certificates.</summary>
    internal string CaCertificateFile => Path.Combine(RuntimeDirectory, "ca.crt");

    /// <summary>A server of the same kind that only <see cref="StoppedSourceFixture"/> uses, so it may be stopped.</summary>
    internal static string GetSourceName(string server) => $"{server}-source";

    /// <summary>
    /// A server of the same kind with an audit log. A separate one: a server refuses every request that it cannot record.
    /// </summary>
    internal static string GetAuditedName(string server) => $"{server}-audited";

    /// <summary>Audit log of the server from <see cref="GetAuditedName"/>.</summary>
    internal string GetAuditLogFile(string server) => Path.Combine(GetAuditDirectory(server), AuditLogName);

    /// <summary>CA of the given server: only the servers of the sample use the main one.</summary>
    internal string GetCaCertificateFile(string server) =>
        server is "vault" or "openbao" ? CaCertificateFile : Path.Combine(SourceDirectory, "ca.crt");

    /// <summary>HTTPS address with a valid certificate.</summary>
    internal Uri GetAddress(string server) => GetAddress(server, TransitServerResource.HttpsEndpointName);

    internal Uri GetAddress(string server, string endpoint) =>
        new(App.GetEndpoint(server, endpoint).GetLeftPart(UriPartial.Authority));

    /// <summary>File the Agent of this server writes the token to.</summary>
    internal string GetAgentTokenFile(string server) => Path.Combine(RuntimeDirectory, $"{server}-agent", "app.token");

    /// <summary>Stand administrator. Uses HTTP: this is stand preparation, not the SDK path.</summary>
    internal async Task<TransitAdmin> CreateAdminAsync(string server, CancellationToken ct, string? @namespace = null)
    {
        var resource = GetServer(server);
        return new TransitAdmin(
            GetAddress(server, TransitServerResource.EndpointName), (await resource.RootToken.GetValueAsync(ct))!, @namespace);
    }

    /// <summary>CA of the given server, to issue certificates in a test.</summary>
    internal StandTls GetTls(string server) => GetServer(server).Tls;

    /// <summary>Creates an empty database on the stand server.</summary>
    /// <returns>Connection string.</returns>
    internal async Task<string> CreateDatabaseAsync(CancellationToken ct)
    {
        var name = $"test_{Guid.NewGuid():N}";
        await using var command = Database.CreateCommand($"CREATE DATABASE {name}");
        await command.ExecuteNonQueryAsync(ct);
        var server = await App.GetConnectionStringAsync(DatabaseServerName, ct);
        return new NpgsqlConnectionStringBuilder(server) { Database = name }.ConnectionString;
    }

    private TransitServerResource GetServer(string server) =>
        App.Services.GetRequiredService<DistributedApplicationModel>().Resources
            .OfType<TransitServerResource>().Single(x => x.Name == server);

    private string SourceDirectory => Path.Combine(RuntimeDirectory, "source");

    private void AddTestResources(IDistributedApplicationTestingBuilder builder)
    {
        var tls = StandTls.Create(SourceDirectory);
        builder.AddTransitServer(GetSourceName("vault"), "hashicorp/vault", "2.2.3", "VAULT", SourceDirectory, tls);
        builder.AddTransitServer(GetSourceName("openbao"), "openbao/openbao", "2.7.4", "BAO", SourceDirectory, tls);
        AddAuditDirectory(builder.AddTransitServer(
            GetAuditedName("vault"), "hashicorp/vault", "2.2.3", "VAULT", SourceDirectory, tls));

        // OpenBao does not enable audit through the API, only in its configuration.
        AddAuditDirectory(builder.AddTransitServer(
                GetAuditedName("openbao"), "openbao/openbao", "2.7.4", "BAO", SourceDirectory, tls))
            .WithContainerFiles("/audit-config", [new ContainerFile { Name = "audit.hcl", Contents = AuditConfig }])
            .WithArgs("-config=/audit-config/audit.hcl");
    }

    private string GetAuditDirectory(string server) => Path.Combine(RuntimeDirectory, $"{server}-log");

    private IResourceBuilder<TransitServerResource> AddAuditDirectory(IResourceBuilder<TransitServerResource> server)
    {
        // The server in the container runs as its own user, so the directory is world-writable, like the one of the Agent.
        var directory = GetAuditDirectory(server.Resource.Name);
        Directory.CreateDirectory(directory);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(directory, (UnixFileMode)0b111_111_111);
        }

        return server.WithBindMount(directory, AuditMount);
    }

    private async Task ConnectDatabaseAsync(CancellationToken ct)
    {
        await App.ResourceNotifications.WaitForResourceHealthyAsync(DatabaseServerName, ct);
        _database = NpgsqlDataSource.Create((await App.GetConnectionStringAsync(DatabaseServerName, ct))!);
        await RecordStore.CreateTableAsync(_database, ct);
    }
}
