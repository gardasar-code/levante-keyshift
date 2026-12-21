using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Отдельный экземпляр SDK: как новый процесс, без общего состояния с другими.</summary>
internal sealed class KeyshiftHost : IAsyncDisposable
{
    private readonly ServiceProvider _services;

    /// <summary>Первый провайдер — маршрут записи, остальные только для чтения.</summary>
    public KeyshiftHost(params (string ProviderId, Action<VaultTransitOptions> Configure)[] providers)
    {
        var services = new ServiceCollection();
        var policy = new PolicyOptions { Purpose = Context.Purpose, Write = CreateRoute(providers[0].ProviderId) };
        foreach (var (providerId, configure) in providers)
        {
            services.AddKeyshiftVaultTransit(providerId, configure);
        }

        foreach (var (providerId, _) in providers.Skip(1))
        {
            policy.Read.Add(CreateRoute(providerId));
        }

        services.AddKeyshift(options => options.Policies.Add(policy));
        _services = services.BuildServiceProvider();
    }

    public static EncryptionContext Context { get; } = EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1");

    public IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

    public IEnvelopeMigrator Migrator => _services.GetRequiredService<IEnvelopeMigrator>();

    public IKeyWrappingProvider Provider => _services.GetServices<IKeyWrappingProvider>().First();

    public async Task<byte[]> ReadAsync(ReadOnlyMemory<byte> envelope, CancellationToken ct)
    {
        using var plaintext = await Encryptor.DecryptAsync(envelope, Context, ct);
        return plaintext.Span.ToArray();
    }

    public ValueTask DisposeAsync() => _services.DisposeAsync();

    private static RouteOptions CreateRoute(string providerId) => new() { ProviderId = providerId, KeyId = TransitRole.KeyId };
}
