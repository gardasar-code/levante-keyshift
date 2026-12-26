using Levante.Keyshift;
using Levante.Keyshift.Samples.PackageTrial;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Npgsql;

// Checks the published packages with a real KMS and a database. try.sh starts the servers and passes their addresses.
// The exit code is 0 only if every check passed.
var limit = TimeSpan.FromMinutes(5);
var isInterrupted = false;
using var stop = new CancellationTokenSource(limit);
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    isInterrupted = true;
    stop.Cancel();
};

var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});

var stand = new Stand(builder.Configuration.GetRequiredSection("Stand"));
// The file that an operator edits while the application runs. Here the trial edits it.
builder.Configuration.AddJsonFile(stand.RouteFile, optional: false, reloadOnChange: true);
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
foreach (var provider in builder.Configuration.GetSection("Providers").GetChildren())
{
    builder.Services.AddKeyshiftVaultTransit(provider.Key, provider);
}

var connectionString = builder.Configuration.GetConnectionString("profiles")
    ?? throw new InvalidOperationException("The connection string 'profiles' is not set. Run try.sh.");
builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(connectionString));
builder.Services.AddSingleton<ProfileStore>();
builder.Services.AddSingleton(stand);
builder.Services.AddSingleton<Trial>();

using var host = builder.Build();
await host.StartAsync(stop.Token);
foreach (var type in (Type[])[typeof(IEnvelopeEncryptor), typeof(VaultTransitOptions)])
{
    Console.WriteLine($"{type.Assembly.GetName().Name} {Stand.GetPackageVersion(type)}");
}

var trial = host.Services.GetRequiredService<Trial>();
try
{
    await trial.RunAsync(stop.Token);
}
catch (OperationCanceledException) when (stop.IsCancellationRequested)
{
    Console.Error.WriteLine(
        isInterrupted ? "Interrupted." : $"FAILED: check {trial.CurrentStep} did not finish, the limit for the whole trial is {limit}.");
    return isInterrupted ? 130 : 1;
}
catch (Exception error) when (error is TrialFailedException or KeyshiftException or NpgsqlException)
{
    Console.Error.WriteLine($"FAILED: check {trial.CurrentStep}. {Describe(error)}");
    return 1;
}

await host.StopAsync(CancellationToken.None);
return 0;

/// <summary>The helper of the entry point.</summary>
internal static partial class Program
{
    /// <summary>The whole chain of causes. Messages of the SDK have no data and no keys.</summary>
    public static string Describe(Exception error)
    {
        var text = error is TrialFailedException ? error.Message : $"{error.GetType().Name}: {error.Message}";
        return error.InnerException is { } inner ? $"{text} <- {Describe(inner)}" : text;
    }
}
