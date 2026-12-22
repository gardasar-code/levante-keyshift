using Levante.Keyshift.Samples.AppHost;
using Microsoft.Extensions.Configuration;

var builder = DistributedApplication.CreateBuilder(args);

// Сюда стенд кладёт сертификат CA и файлы токенов, как это делал бы Vault Agent. Каталог исключён из git.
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
