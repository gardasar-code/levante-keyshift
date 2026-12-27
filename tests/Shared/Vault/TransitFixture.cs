using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Shared.Vault;

/// <summary>Server, token file and a provider built through the public registration.</summary>
internal sealed class TransitFixture : IAsyncDisposable
{
    public const string KeyId = "profile-key";
    public const string KeyName = "profile_key.v1";

    private readonly ServiceProvider _services;

    private TransitFixture(FakeTransitServer server, string tokenFile, ServiceProvider services)
    {
        Server = server;
        TokenFile = tokenFile;
        _services = services;
    }

    public FakeTransitServer Server { get; }

    public string TokenFile { get; }

    public IServiceProvider Services => _services;

    public IKeyWrappingProvider Provider => _services.GetRequiredService<IKeyWrappingProvider>();

    public static async Task<TransitFixture> StartAsync(
        CancellationToken ct,
        Action<VaultTransitOptions>? configure = null,
        Action<IServiceCollection>? configureServices = null,
        FakeTransitServer? server = null,
        string providerId = "vault-a",
        string token = "token-1",
        Func<IServiceCollection, string, Action<VaultTransitOptions>, IServiceCollection>? register = null)
    {
        server ??= (await FakeTransitServer.StartAsync(ct)).AddKey(KeyName);
        var tokenFile = Path.Combine(Directory.CreateTempSubdirectory("keyshift-").FullName, "token");
        await File.WriteAllTextAsync(tokenFile, token + "\n", ct);
        var services = new ServiceCollection();
        register ??= static (x, id, options) => x.AddKeyshiftVaultTransit(id, options);
        register(services, providerId, options =>
        {
            options.Address = server.Address;
            options.AllowInsecureHttp = true;
            options.TokenFile = tokenFile;
            options.RetryBaseDelay = TimeSpan.FromMilliseconds(1);

            // Far above what any test needs. A loaded machine may spend the default 5 seconds before the request: macOS loads
            // client certificates one at a time. Tests of the timeout set their own.
            options.OperationTimeout = TimeSpan.FromMinutes(1);
            options.Keys.Add(new VaultTransitKeyOptions { KeyId = KeyId, TransitKeyName = KeyName });
            configure?.Invoke(options);
        });
        configureServices?.Invoke(services);
        return new TransitFixture(server, tokenFile, services.BuildServiceProvider());
    }

    public static WrapContext Context(byte seed = 1) =>
        new(KeyId, System.Security.Cryptography.SHA256.HashData([seed]));

    public async ValueTask DisposeAsync()
    {
        await _services.DisposeAsync();
        await Server.DisposeAsync();
        Directory.Delete(Path.GetDirectoryName(TokenFile)!, recursive: true);
    }
}
