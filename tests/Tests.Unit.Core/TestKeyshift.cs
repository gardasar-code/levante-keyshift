using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core;

/// <summary>Ядро с двумя независимыми тестовыми KMS: <c>kms-a</c> (полный) и <c>kms-b</c> (минимальный).</summary>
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
        var services = new ServiceCollection();
        services.AddSingleton<IKeyWrappingProvider>(KmsA);
        services.AddSingleton<IKeyWrappingProvider>(KmsB);
        services.AddKeyshift(configure ?? WriteToA);
        configureServices?.Invoke(services);
        _services = services.BuildServiceProvider();
    }

    public static EncryptionContext Context { get; } = EncryptionContext.Create(Tenant, Purpose, "obj-ñ-42");

    public InMemoryKeyWrappingProvider InnerA { get; } = new InMemoryKeyWrappingProvider("kms-a").AddKey(Key).AddKey("other-key");

    public RecordingProvider KmsA { get; }

    public RecordingProvider KmsB { get; }

    public IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

    public IEnvelopeMigrator Migrator => _services.GetRequiredService<IEnvelopeMigrator>();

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
