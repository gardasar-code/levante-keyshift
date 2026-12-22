using Levante.Keyshift.Samples.AppHost;
using Microsoft.Extensions.Configuration;

var builder = DistributedApplication.CreateBuilder(args);

// The stand puts the CA certificate and token files here, as Vault Agent would. The directory is excluded from git.
var runtimeDirectory = Path.GetFullPath(
    builder.Configuration["Keyshift:RuntimeDirectory"] ?? Path.Combine(builder.AppHostDirectory, ".run"));
var tls = StandTls.Create(runtimeDirectory);

var vault = builder.AddTransitServer("vault", "hashicorp/vault", "2.2.2", "VAULT", runtimeDirectory, tls);
var openBao = builder.AddTransitServer("openbao", "openbao/openbao", "2.7.4", "BAO", runtimeDirectory, tls);
builder.AddTransitAgent(vault, "hashicorp/vault", "2.2.2", runtimeDirectory, tls);
builder.AddTransitAgent(openBao, "openbao/openbao", "2.7.4", runtimeDirectory, tls);

builder.AddDotnetProject("demo", "../Samples.ConsoleDemo/Samples.ConsoleDemo.csproj")
    .WithTransit("vault-a", vault, tls)
    .WithTransit("openbao-b", openBao, tls);

await builder.Build().RunAsync();
