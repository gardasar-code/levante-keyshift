using System.Globalization;

namespace Levante.Keyshift.Samples.AppHost;

internal static class TransitServerExtensions
{
    /// <summary>Stand files directory inside the containers.</summary>
    private const string ContainerDirectory = "/keyshift";

    /// <summary>
    /// Starts a server with a random root token and prepares Transit: key, policy, application token file and
    /// AppRole for the Agent.
    /// </summary>
    public static IResourceBuilder<TransitServerResource> AddTransitServer(
        this IDistributedApplicationBuilder builder,
        string name,
        string image,
        string tag,
        string environmentPrefix,
        string runtimeDirectory,
        StandTls tls)
    {
        var rootToken = builder.AddParameter(
            $"{name}-root-token", new GenerateParameterDefault { MinLength = 32, Special = false }, secret: true);
        var valid = tls.IssueValid(name);
        var expired = tls.IssueExpired(name);
        var otherName = tls.IssueForOtherName();
        return builder.AddResource(new TransitServerResource(name, rootToken.Resource, runtimeDirectory, tls))
            .WithImage(image, tag)
            .WithImageRegistry("docker.io")
            .WithContainerRuntimeArgs("--cap-add=IPC_LOCK")
            .WithArgs("server", "-dev", $"-config={ContainerDirectory}/listeners.hcl")
            .WithContainerFiles(
                ContainerDirectory,
                [
                    Item("listeners.hcl", CreateListenersConfig()),
                    .. Pair("valid", valid),
                    .. Pair("expired", expired),
                    .. Pair("other-name", otherName),
                    Item("ca.crt", tls.CaCertificatePem),
                ])
            .WithHttpEndpoint(targetPort: 8200, name: TransitServerResource.EndpointName)
            .WithHttpsEndpoint(targetPort: TransitServerResource.HttpsPort, name: TransitServerResource.HttpsEndpointName)
            .WithHttpsEndpoint(targetPort: TransitServerResource.ExpiredPort, name: TransitServerResource.ExpiredEndpointName)
            .WithHttpsEndpoint(
                targetPort: TransitServerResource.OtherNamePort, name: TransitServerResource.OtherNameEndpointName)
            .WithHttpsEndpoint(
                targetPort: TransitServerResource.ClientCertificatePort,
                name: TransitServerResource.ClientCertificateEndpointName)
            .WithEnvironment($"{environmentPrefix}_DEV_ROOT_TOKEN_ID", rootToken)
            .WithEnvironment($"{environmentPrefix}_DEV_LISTEN_ADDRESS", "0.0.0.0:8200")
            .WithHttpHealthCheck("/v1/sys/health", endpointName: TransitServerResource.EndpointName)
            .OnResourceReady(static (resource, _, ct) => BootstrapAsync(resource, ct));
    }

    /// <summary>
    /// Starts an Agent next to the server. The Agent connects to the server over TLS and puts the token into a directory on the host.
    /// </summary>
    public static IResourceBuilder<TransitAgentResource> AddTransitAgent(
        this IDistributedApplicationBuilder builder,
        IResourceBuilder<TransitServerResource> server,
        string image,
        string tag,
        string runtimeDirectory,
        StandTls tls)
    {
        // The Agent in the container runs as its own user, so the directory is world-writable. This is acceptable
        // only in the stand's temporary directory: in a production deployment the directory is accessible only to the application and the Agent.
        var sinkDirectory = Path.Combine(runtimeDirectory, $"{server.Resource.Name}-agent");
        Directory.CreateDirectory(sinkDirectory);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(sinkDirectory, (UnixFileMode)0b111_111_111);
        }

        var agent = new TransitAgentResource($"{server.Resource.Name}-agent", server.Resource, sinkDirectory);
        return builder.AddResource(agent)
            .WithImage(image, tag)
            .WithImageRegistry("docker.io")
            .WithArgs("agent", $"-config={ContainerDirectory}/agent.hcl")
            .WithBindMount(sinkDirectory, "/sink")
            .WithContainerFiles(ContainerDirectory, (_, _) =>
            {
                // Credentials appear after the server is prepared, and the files are created only after the wait.
                var (roleId, secretId) = server.Resource.AgentCredentials
                    ?? throw new InvalidOperationException("The stand server did not issue AppRole credentials.");
                return Task.FromResult<IEnumerable<ContainerFileSystemItem>>(
                [
                    Item("agent.hcl", CreateAgentConfig(server.Resource.Name)),
                    Item("ca.crt", tls.CaCertificatePem),
                    Item("role-id", roleId),
                    Item("secret-id", secretId),
                ]);
            })
            .WaitFor(server);
    }

    /// <summary>Passes the HTTPS address, CA and token file to the project. The token itself does not go into environment variables.</summary>
    public static IResourceBuilder<T> WithTransit<T>(
        this IResourceBuilder<T> builder, string providerId, IResourceBuilder<TransitServerResource> server, StandTls tls)
        where T : IResourceWithEnvironment, IResourceWithWaitSupport =>
        builder
            .WithEnvironment($"Providers__{providerId}__Address", server.Resource.HttpsEndpoint)
            .WithEnvironment($"Providers__{providerId}__CaCertificateFile", tls.CaCertificateFile)
            // The temporary stand CA publishes neither CRL nor OCSP. Keep the default with a CA that does.
            .WithEnvironment($"Providers__{providerId}__CertificateRevocationMode", "NoCheck")
            .WithEnvironment($"Providers__{providerId}__TokenFile", server.Resource.AppTokenFile)
            .WaitFor(server);

    private static async Task BootstrapAsync(TransitServerResource resource, CancellationToken cancellationToken)
    {
        var rootToken = await resource.RootToken.GetValueAsync(cancellationToken)
            ?? throw new InvalidOperationException("The stand root token has not been created.");
        using var admin = new TransitAdmin(new Uri(resource.Endpoint.Url), rootToken);
        await admin.EnableTransitAsync(cancellationToken);
        await admin.CreateKeyAsync(TransitServerResource.KeyName, cancellationToken);
        var policies = new List<string> { TransitAdmin.CreatePolicy(TransitServerResource.KeyName, "encrypt", "decrypt") };
        foreach (var key in TransitServerResource.IndexKeyNames)
        {
            await admin.CreateIndexKeyAsync(key, cancellationToken);
            policies.Add(TransitAdmin.CreatePolicy(key, "hmac"));
        }

        await admin.WritePolicyAsync(TransitServerResource.AppPolicy, string.Join('\n', policies), cancellationToken);
        await TransitAdmin.WriteTokenFileAsync(
            resource.AppTokenFile,
            await admin.CreateTokenAsync(TransitServerResource.AppPolicy, cancellationToken),
            cancellationToken);
        resource.AgentCredentials = await admin.CreateAppRoleAsync(
            TransitServerResource.AgentRole,
            TransitServerResource.AppPolicy,
            TransitServerResource.AgentTokenTtl,
            cancellationToken);
    }

    private static string CreateListenersConfig() => string.Join('\n', new[]
    {
        (TransitServerResource.HttpsPort, "valid", string.Empty),
        (TransitServerResource.ExpiredPort, "expired", string.Empty),
        (TransitServerResource.OtherNamePort, "other-name", string.Empty),
        (
            TransitServerResource.ClientCertificatePort,
            "valid",
            $"""
              tls_require_and_verify_client_cert = true
              tls_client_ca_file                 = "{ContainerDirectory}/ca.crt"
            """),
    }.Select(static x => string.Create(CultureInfo.InvariantCulture, $$"""
        listener "tcp" {
          address       = "0.0.0.0:{{x.Item1}}"
          tls_cert_file = "{{ContainerDirectory}}/{{x.Item2}}.crt"
          tls_key_file  = "{{ContainerDirectory}}/{{x.Item2}}.key"
        {{x.Item3}}
        }
        """)));

    private static string CreateAgentConfig(string server) => string.Create(CultureInfo.InvariantCulture, $$"""
        vault {
          address = "https://{{server}}:{{TransitServerResource.HttpsPort}}"
          ca_cert = "{{ContainerDirectory}}/ca.crt"
        }

        auto_auth {
          method "approle" {
            config = {
              role_id_file_path                   = "{{ContainerDirectory}}/role-id"
              secret_id_file_path                 = "{{ContainerDirectory}}/secret-id"
              remove_secret_id_file_after_reading = false
            }
          }

          sink "file" {
            config = {
              path = "/sink/app.token"
              mode = 0644
            }
          }
        }
        """);

    private static ContainerFile[] Pair(string name, PemPair pair) =>
        [Item($"{name}.crt", pair.Certificate), Item($"{name}.key", pair.PrivateKey)];

    /// <summary>The files are read by the server user in the container, so they are world-readable. The host does not see them.</summary>
    private static ContainerFile Item(string name, string contents) =>
        new() { Name = name, Contents = contents, Mode = (UnixFileMode)0b100_100_100 };
}
