using System.Security.Cryptography;
using Levante.Keyshift.Policies;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

/// <summary>
/// The promise of ADR-021: records of Wire v1 stay readable. The stored envelopes are read through the public API, as an
/// application would do it. If a test here fails, the change breaks records of users: do not update the expected values.
/// </summary>
public sealed class CompatibilityTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm, 0, "d1d9f8b53b3c5890fd42b97be83ac374d3c8c47c6165c3806b06e37650a10124")]
    [InlineData(EnvelopeFormat.Aes256Gcm, 1, "3024474ad8bcc93cf5c681e3641f24f29870ad330c6850c5027d5069e37e1b30")]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305, 0, "f9c71a82354435b52fc50060b996b0229ffbf2adb23d8dbd2a80ed1dbd63a5d3")]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305, 1, "184b8e0129dce514ce1be7cf03538121cf4fabfb91ef1355b3eeee039937be9e")]
    public void Should_Keep_Stored_Envelopes_When_Vectors_Are_Generated_Again(int algorithmId, int sample, string expected) =>
        Assert.Equal(expected, Convert.ToHexStringLower(SHA256.HashData(GetVector(algorithmId).Samples[sample].Envelope)));

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm)]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305)]
    public async Task Should_Read_Stored_Envelopes_When_Public_Api_Is_Used(int algorithmId)
    {
        var vector = GetVector(algorithmId);
        await using var services = CreateServices(vector, algorithmId);
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();

        foreach (var (_, _, envelope) in vector.Samples)
        {
            using var plaintext = await encryptor.DecryptAsync(envelope, vector.Context, Ct);
            Assert.Equal(vector.Hex("plaintextHex"), plaintext.Span);
        }
    }

    [Theory]
    [InlineData(EnvelopeFormat.Aes256Gcm)]
    [InlineData(EnvelopeFormat.ChaCha20Poly1305)]
    public async Task Should_Move_Stored_Envelopes_When_Write_Route_Is_Another_Kms(int algorithmId)
    {
        var vector = GetVector(algorithmId);
        await using var services = CreateServices(vector, algorithmId);
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();
        var migrator = services.GetRequiredService<IEnvelopeMigrator>();

        foreach (var (_, _, envelope) in vector.Samples)
        {
            var result = await migrator.MigrateAsync(envelope, vector.Context, Ct);

            Assert.Equal(MigrationAction.Rewrapped, result.Action);
            Assert.Equal("kms-new", EnvelopeFormat.ReadUnverifiedRoute(result.Envelope.Span).ProviderId);
            using var plaintext = await encryptor.DecryptAsync(result.Envelope, vector.Context, Ct);
            Assert.Equal(vector.Hex("plaintextHex"), plaintext.Span);
        }
    }

    /// <summary>The name of a tenant key is written in the record and exists in the KMS.</summary>
    [Fact]
    public void Should_Keep_Name_Of_Tenant_Key() => Assert.Equal(
        "profile-0123456789abcdef0123456789abcdef",
        KeyRoute.Substitute("profile-{tenant}", Guid.Parse("01234567-89AB-CDEF-0123-456789ABCDEF")));

    private static TestVector GetVector(int algorithmId) =>
        algorithmId == EnvelopeFormat.Aes256Gcm ? TestVector.Current : TestVector.ChaCha20;

    /// <summary>
    /// SHA-256 of the AAD of the vector. A KMS with a binding stores it with the wrapped key and refuses any other value.
    /// </summary>
    private static string GetBinding(int algorithmId) => algorithmId == EnvelopeFormat.Aes256Gcm
        ? "762c1f48abff6161d237291930a1215bd8011ac1c5f29d2b5870bbf357f398fa"
        : "740728c5488af48a091cd14cb0e54c54447a35cdf71608c64be470ecd1984d59";

    private static ServiceProvider CreateServices(TestVector vector, int algorithmId) => TestKeyshift.CreateServices(
        [
            new InMemoryKeyWrappingProvider("kms-new").AddKey("new-key"),
            .. vector.Samples.Select(x => new FixtureProvider(x.ProviderId, x.Kek, GetBinding(algorithmId))),
        ],
        services => services.AddKeyshift(options =>
        {
            var policy = new PolicyOptions
            {
                Purpose = vector.Context.Purpose,
                Write = new RouteOptions { ProviderId = "kms-new", KeyId = "new-key", AlgorithmId = algorithmId },
            };
            foreach (var (providerId, _, _) in vector.Samples)
            {
                policy.Read.Add(new RouteOptions { ProviderId = providerId, KeyId = "test-key", AlgorithmId = algorithmId });
            }

            options.Policies.Add(policy);
        }));

    /// <summary>The KMS of the vectors: <c>iv || ciphertext || tag</c> of AES-256-GCM. Only unwraps.</summary>
    private sealed class FixtureProvider(string providerId, byte[] kek, string binding) : IKeyWrappingProvider
    {
        public string ProviderId => providerId;

        public ProviderCapabilities Capabilities => ProviderCapabilities.ContextBinding;

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken = default)
        {
            Assert.Equal("test-key", context.KeyId);
            Assert.Equal(binding, Convert.ToHexStringLower(context.Binding.Span));
            var key = new byte[SecretKey.Size];
            using var aes = new AesGcm(kek, 16);
            aes.Decrypt(wrappedKey.Span[..12], wrappedKey.Span[12..44], wrappedKey.Span[44..], key);
            destination.Import(key);
            return Task.CompletedTask;
        }

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<RewrapResult> RewrapAsync(
            ReadOnlyMemory<byte> wrappedKey, WrapContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();
    }
}
