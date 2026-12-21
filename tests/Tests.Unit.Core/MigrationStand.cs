using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core;

/// <summary>Два KMS с одинаковым именем ключа и политика, маршрут записи которой переключается на ходу.</summary>
internal sealed class MigrationStand : IDisposable
{
    private const string Policy = "Policies:0";

    private readonly ServiceProvider _services;
    private readonly IConfigurationRoot _configuration;

    public MigrationStand()
    {
        KmsA = new RecordingProvider(InnerA);
        KmsB = new RecordingProvider(new KeyWrapPaddedProvider("kms-b").AddKey(TestKeyshift.Key));
        _configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            [$"{Policy}:Purpose"] = TestKeyshift.Purpose,
            [$"{Policy}:Write:ProviderId"] = "kms-a",
            [$"{Policy}:Write:KeyId"] = TestKeyshift.Key,
            [$"{Policy}:Read:0:ProviderId"] = "kms-a",
            [$"{Policy}:Read:0:KeyId"] = TestKeyshift.Key,
            [$"{Policy}:Read:1:ProviderId"] = "kms-b",
            [$"{Policy}:Read:1:KeyId"] = TestKeyshift.Key,
        }).Build();
        _services = new ServiceCollection()
            .AddSingleton<IKeyWrappingProvider>(KmsA)
            .AddSingleton<IKeyWrappingProvider>(KmsB)
            .AddKeyshift(_configuration)
            .BuildServiceProvider();
        Encryptor = _services.GetRequiredService<IEnvelopeEncryptor>();
        Migrator = _services.GetRequiredService<IEnvelopeMigrator>();
    }

    public InMemoryKeyWrappingProvider InnerA { get; } = new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key);

    public RecordingProvider KmsA { get; }

    public RecordingProvider KmsB { get; }

    public IEnvelopeEncryptor Encryptor { get; }

    public IEnvelopeMigrator Migrator { get; }

    public void WriteTo(string providerId)
    {
        _configuration[$"{Policy}:Write:ProviderId"] = providerId;
        _configuration.Reload();
    }

    public Task<byte[]> EncryptAsync(byte[] plaintext, CancellationToken ct) =>
        Encryptor.EncryptAsync(plaintext, TestKeyshift.Context, ct);

    public Task<MigrationResult> MigrateAsync(ReadOnlyMemory<byte> envelope, CancellationToken ct) =>
        Migrator.MigrateAsync(envelope, TestKeyshift.Context, ct);

    public async Task<byte[]> ReadAsync(ReadOnlyMemory<byte> envelope, CancellationToken ct)
    {
        using var plaintext = await Encryptor.DecryptAsync(envelope, TestKeyshift.Context, ct);
        return plaintext.Span.ToArray();
    }

    public void Dispose() => _services.Dispose();
}
