using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core;

/// <summary>Core with two independent test KMSs: <c>kms-a</c> (full) and <c>kms-b</c> (minimal).</summary>
internal sealed class TestKeyshift : IDisposable
{
    public const string Purpose = "profile.email";
    public const string Key = "profile-key";

    public static readonly Guid Tenant = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");

    private readonly ServiceProvider _services;

    public TestKeyshift(Action<KeyshiftOptions>? configure = null, Action<IServiceCollection>? configureServices = null)
    {
        KmsA = new RecordingProvider(InnerA);
        KmsB = new RecordingProvider(new KeyWrapPaddedProvider("kms-b").AddKey(Key));
        _services = CreateServices(
            [KmsA, KmsB],
            x =>
            {
                x.AddKeyshift(configure ?? WriteToA);
                configureServices?.Invoke(x);
            });
    }

    public static EncryptionContext Context { get; } = EncryptionContext.Create(Tenant, Purpose, "obj-ñ-42");

    public InMemoryKeyWrappingProvider InnerA { get; } = new InMemoryKeyWrappingProvider("kms-a").AddKey(Key).AddKey("other-key");

    public RecordingProvider KmsA { get; }

    public RecordingProvider KmsB { get; }

    public IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

    public IEnvelopeMigrator Migrator => _services.GetRequiredService<IEnvelopeMigrator>();

    /// <summary>Container with the given KMSs. The caller registers the core and disposes the result.</summary>
    public static ServiceProvider CreateServices(IEnumerable<IKeyWrappingProvider> providers, Action<IServiceCollection> configure)
    {
        var services = new ServiceCollection();
        foreach (var provider in providers)
        {
            services.AddSingleton(provider);
        }

        configure(services);
        return services.BuildServiceProvider();
    }

    public static void WriteToA(KeyshiftOptions options) => options.Policies.Add(CreatePolicy("kms-a"));

    public static PolicyOptions CreatePolicy(string writeProvider, params string[] readProviders)
    {
        var policy = new PolicyOptions
        {
            Purpose = Purpose,
            Write = new RouteOptions { ProviderId = writeProvider, KeyId = Key },
        };
        foreach (var provider in readProviders)
        {
            policy.Read.Add(new RouteOptions { ProviderId = provider, KeyId = Key });
        }

        return policy;
    }

    public void Dispose() => _services.Dispose();
}
