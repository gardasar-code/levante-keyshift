using Levante.Keyshift.Samples.AppHost;
using Microsoft.Extensions.Configuration;

var builder = DistributedApplication.CreateBuilder(args);

// Сюда стенд кладёт файлы токенов, как это делал бы Vault Agent. Каталог исключён из git.
var runtimeDirectory = Path.GetFullPath(
    builder.Configuration["Keyshift:RuntimeDirectory"] ?? Path.Combine(builder.AppHostDirectory, ".run"));

var vault = builder.AddTransitServer("vault", "hashicorp/vault", "2.2.2", "VAULT", runtimeDirectory);
var openBao = builder.AddTransitServer("openbao", "openbao/openbao", "2.7.4", "BAO", runtimeDirectory);

builder.AddDotnetProject("demo", "../Samples.ConsoleDemo/Samples.ConsoleDemo.csproj")
    .WithTransit("vault-a", vault)
    .WithTransit("openbao-b", openBao);

await builder.Build().RunAsync();
