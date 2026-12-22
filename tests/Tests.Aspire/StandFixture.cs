using System.Net.Sockets;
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
/// One stand per assembly: Vault, OpenBao, their Agents and the demo from the sample, plus PostgreSQL and two more servers for
/// the migration tests. Each test creates its own keys, tokens and records.
/// </summary>
public sealed class StandFixture : IAsyncLifetime
{
    private const string DatabaseName = "database";

    private static readonly TimeSpan StartTimeout = TimeSpan.FromMinutes(3);

    private readonly DirectoryInfo _runtime = Directory.CreateTempSubdirectory("keyshift-stand-");
    private readonly string _databasePassword = Guid.NewGuid().ToString("N");
    private DistributedApplication? _app;
    private NpgsqlDataSource? _database;

    /// <summary>PostgreSQL with the table from <see cref="RecordStore"/>.</summary>
    internal NpgsqlDataSource Database => _database!;

    internal DistributedApplication App => _app!;

    internal string RuntimeDirectory => _runtime.FullName;

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(StartTimeout);
        var builder = await DistributedApplicationTestingBuilder.CreateAsync<TransitServerResource>(
            [$"--Keyshift:RuntimeDirectory={_runtime.FullName}"], timeout.Token);

        // Dev-mode servers print the root token, so their log must not get into CI output.
        builder.Services.AddLogging(static logging => logging.AddFilter(
            static (category, level) => level >= LogLevel.Warning
                && !(category?.Contains(".Resources.", StringComparison.Ordinal) ?? false)));
        AddMigrationResources(builder);
        _app = await builder.BuildAsync(timeout.Token);
        await _app.StartAsync(timeout.Token);
        await Task.WhenAll(
            _app.ResourceNotifications.WaitForResourceHealthyAsync("vault", timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync("openbao", timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync(GetSourceName("vault"), timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync(GetSourceName("openbao"), timeout.Token),
            CreateDatabaseAsync(timeout.Token));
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

    /// <summary>CA of the given server: the source servers have their own.</summary>
    internal string GetCaCertificateFile(string server) =>
        server.EndsWith("-source", StringComparison.Ordinal) ? Path.Combine(SourceDirectory, "ca.crt") : CaCertificateFile;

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

    private TransitServerResource GetServer(string server) =>
        App.Services.GetRequiredService<DistributedApplicationModel>().Resources
            .OfType<TransitServerResource>().Single(x => x.Name == server);

    private string SourceDirectory => Path.Combine(RuntimeDirectory, "source");

    private void AddMigrationResources(IDistributedApplicationTestingBuilder builder)
    {
        var tls = StandTls.Create(SourceDirectory);
        builder.AddTransitServer(GetSourceName("vault"), "hashicorp/vault", "2.2.2", "VAULT", SourceDirectory, tls);
        builder.AddTransitServer(GetSourceName("openbao"), "openbao/openbao", "2.7.4", "BAO", SourceDirectory, tls);
        builder.AddContainer(DatabaseName, "postgres", "18.6")
            .WithImageRegistry("docker.io")
            .WithEnvironment("POSTGRES_PASSWORD", _databasePassword)
            .WithEndpoint(targetPort: 5432, name: "tcp", scheme: "tcp");
    }

    private async Task CreateDatabaseAsync(CancellationToken ct)
    {
        await App.ResourceNotifications.WaitForResourceAsync(DatabaseName, KnownResourceStates.Running, ct);
        var endpoint = App.GetEndpoint(DatabaseName, "tcp");
        _database = NpgsqlDataSource.Create(new NpgsqlConnectionStringBuilder
        {
            Host = endpoint.Host,
            Port = endpoint.Port,
            Username = "postgres",
            Password = _databasePassword,
        }.ConnectionString);

        // The container runs before the server accepts connections. Until then the proxy closes them, and depending on the
        // moment the driver reports it either as its own exception or as a socket one.
        while (true)
        {
            try
            {
                await RecordStore.CreateTableAsync(_database, ct);
                return;
            }
            catch (Exception error) when (error is SocketException or IOException
                or NpgsqlException and not PostgresException { SqlState: not PostgresErrorCodes.CannotConnectNow })
            {
                await Task.Delay(TimeSpan.FromMilliseconds(200), ct);
            }
        }
    }
}
