using Levante.Keyshift.Samples.AppHost;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

var builder = DistributedApplication.CreateBuilder(args);

// While PostgreSQL starts, its health check logs an exception every second. The dashboard shows the state anyway.
builder.Services.AddLogging(
    static logging => logging.AddFilter("Microsoft.Extensions.Diagnostics.HealthChecks", LogLevel.None));

// The stand puts the CA certificate and token files here, as Vault Agent would. The directory is excluded from git.
var runtimeDirectory = Path.GetFullPath(
    builder.Configuration["Stand:RuntimeDirectory"] ?? Path.Combine(builder.AppHostDirectory, ".run"));
var tls = StandTls.Create(runtimeDirectory);

var vault = builder.AddTransitServer("vault", "hashicorp/vault", "2.2.3", "VAULT", runtimeDirectory, tls);
var openBao = builder.AddTransitServer("openbao", "openbao/openbao", "2.7.4", "BAO", runtimeDirectory, tls);
builder.AddTransitAgent(vault, "hashicorp/vault", "2.2.3", runtimeDirectory, tls);
builder.AddTransitAgent(openBao, "openbao/openbao", "2.7.4", runtimeDirectory, tls);

builder.AddDotnetProject("demo", "../Samples.ConsoleDemo/Samples.ConsoleDemo.csproj")
    .WithTransit("vault-a", vault, tls)
    .WithTransit("openbao-b", openBao, tls);

// No volume: the servers above keep their keys in memory, so old records would be unreadable after a restart anyway.
var postgres = builder.AddPostgres("postgres").WithImageTag("18.6");
var entities = postgres.AddDatabase("entities");
builder.AddDotnetProject("entity-demo", "../Samples.EntityFrameworkCore/Samples.EntityFrameworkCore.csproj")
    .WithTransit("vault-a", vault, tls)
    .WithTransit("openbao-b", openBao, tls)
    .WithReference(entities)
    .WaitFor(entities);

var profiles = postgres.AddDatabase("profiles");
builder.AddDotnetProject("web", "../Samples.WebDemo/Samples.WebDemo.csproj")
    .WithHttpEndpoint(port: 5280)
    .WithHttpHealthCheck("/health/ready")
    .WithEnvironment("ASPNETCORE_ENVIRONMENT", "Development")
    .WithDevelopmentTokens(Path.Combine(runtimeDirectory, "web"), "tenant-a", "tenant-b")
    .WithTransit("vault-a", vault, tls)
    .WithTransit("openbao-b", openBao, tls)
    .WithReference(profiles)
    .WaitFor(profiles);

var search = postgres.AddDatabase("search");
builder.AddDotnetProject("search-demo", "../Samples.SearchDemo/Samples.SearchDemo.csproj")
    .WithTransit("vault-a", vault, tls)
    .WithReference(search)
    .WaitFor(search);

await builder.Build().RunAsync();
