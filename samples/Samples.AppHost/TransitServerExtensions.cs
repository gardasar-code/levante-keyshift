namespace Levante.Keyshift.Samples.AppHost;

internal static class TransitServerExtensions
{
    /// <summary>
    /// Поднимает сервер со случайным корневым токеном и готовит Transit: ключ, политику и файл токена приложения.
    /// </summary>
    public static IResourceBuilder<TransitServerResource> AddTransitServer(
        this IDistributedApplicationBuilder builder,
        string name,
        string image,
        string tag,
        string environmentPrefix,
        string runtimeDirectory)
    {
        var rootToken = builder.AddParameter(
            $"{name}-root-token", new GenerateParameterDefault { MinLength = 32, Special = false }, secret: true);
        return builder.AddResource(new TransitServerResource(name, rootToken.Resource, runtimeDirectory))
            .WithImage(image, tag)
            .WithImageRegistry("docker.io")
            .WithContainerRuntimeArgs("--cap-add=IPC_LOCK")
            .WithHttpEndpoint(targetPort: 8200, name: TransitServerResource.EndpointName)
            .WithEnvironment($"{environmentPrefix}_DEV_ROOT_TOKEN_ID", rootToken)
            .WithEnvironment($"{environmentPrefix}_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .WithHttpHealthCheck("/v1/sys/health")
            .OnResourceReady(static (resource, _, ct) => BootstrapAsync(resource, ct));
    }

    /// <summary>Передаёт проекту адрес и файл токена. Сам токен в переменные окружения не попадает.</summary>
    public static IResourceBuilder<T> WithTransit<T>(
        this IResourceBuilder<T> builder, string providerId, IResourceBuilder<TransitServerResource> server)
        where T : IResourceWithEnvironment, IResourceWithWaitSupport =>
        builder
            .WithEnvironment($"Providers__{providerId}__Address", server.Resource.Endpoint)
            .WithEnvironment($"Providers__{providerId}__TokenFile", server.Resource.AppTokenFile)
            .WithEnvironment($"Providers__{providerId}__AllowInsecureHttp", "true")
            .WaitFor(server);

    private static async Task BootstrapAsync(TransitServerResource resource, CancellationToken cancellationToken)
    {
        var rootToken = await resource.RootToken.GetValueAsync(cancellationToken)
            ?? throw new InvalidOperationException("Корневой токен стенда не создан.");
        using var admin = new TransitAdmin(new Uri(resource.Endpoint.Url), rootToken);
        await admin.EnableTransitAsync(cancellationToken);
        await admin.CreateKeyAsync(TransitServerResource.KeyName, cancellationToken);
        await admin.WritePolicyAsync(
            "keyshift-app",
            TransitAdmin.CreatePolicy(TransitServerResource.KeyName, "encrypt", "decrypt"),
            cancellationToken);
        await TransitAdmin.WriteTokenFileAsync(
            resource.AppTokenFile, await admin.CreateTokenAsync("keyshift-app", cancellationToken), cancellationToken);
    }
}
