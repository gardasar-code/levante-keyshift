using System.Diagnostics;
using Levante.Keyshift.Tests.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Npgsql;

[assembly: AssemblyFixture(typeof(PostgresFixture))]

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

/// <summary>
/// PostgreSQL in Docker, one container per test process. The Aspire stand builds for a single target framework, and these tests need
/// both versions of EF Core.
/// </summary>
public sealed class PostgresFixture : IAsyncLifetime
{
    private const string Image = "postgres:18.6";
    private const string Password = "test-only";

    private static readonly TimeSpan StartTimeout = TimeSpan.FromMinutes(3);

    private string? _container;

    public string ConnectionString { get; private set; } = "";

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(StartTimeout);
        _container = await RunAsync(
            "docker", timeout.Token, "run", "--detach", "--rm", "--publish", "127.0.0.1::5432", "--env", $"POSTGRES_PASSWORD={Password}", Image);
        var address = await RunAsync("docker", timeout.Token, "port", _container, "5432/tcp");
        ConnectionString = $"Host=127.0.0.1;Port={address.Split(':')[^1]};Username=postgres;Password={Password};Database=entities";
        await using var db = new TestDbContext(new DbContextOptionsBuilder<TestDbContext>().UseNpgsql(ConnectionString).Options);
        while (true)
        {
            try
            {
                await db.Database.EnsureCreatedAsync(timeout.Token);
                return;
            }
            catch (Exception error) when (error is NpgsqlException || error.InnerException is NpgsqlException)
            {
                // Until the server listens, Docker accepts a connection and closes it.
                await Task.Delay(200, timeout.Token);
            }
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_container is not null)
        {
            await RunAsync("docker", CancellationToken.None, "stop", "--time", "1", _container);
        }
    }

    /// <summary>Runs a process and returns its output. A non-zero exit code throws an exception with the process output.</summary>
    internal static async Task<string> RunAsync(string file, CancellationToken ct, params string[] arguments)
    {
        using var process = Process.Start(
            new ProcessStartInfo(file, arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var error = process.StandardError.ReadToEndAsync(ct);
        try
        {
            await process.WaitForExitAsync(ct);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw;
        }

        return process.ExitCode == 0
            ? (await output).Trim()
            : throw new InvalidOperationException($"{file} {arguments[0]}: exit code {process.ExitCode}\n{await output}\n{await error}");
    }
}
