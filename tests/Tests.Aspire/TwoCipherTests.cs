using System.Text;
using Levante.Keyshift.Format;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>
/// Two layers on two KMSs. The inner one does not use AES anywhere: neither for the data nor for the wrapping of its key.
/// </summary>
public sealed class TwoCipherTests(StandFixture stand)
{
    private static readonly byte[] Plaintext = Encoding.UTF8.GetBytes("user@example.invalid");
    private static readonly EncryptionContext Inner = EncryptionContext.Create(Guid.NewGuid(), "profile.email.inner", "profile-1");
    private static readonly EncryptionContext Outer = EncryptionContext.Create(Inner.TenantId, "profile.email", "profile-1");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("vault", "openbao")]
    [InlineData("openbao", "vault")]
    public async Task Should_Keep_Inner_Layer_Sealed_When_Outer_One_Is_Opened(string outerServer, string innerServer)
    {
        using var outer = await TransitRole.CreateAsync(stand, outerServer, Ct);
        using var inner = await TransitRole.CreateAsync(stand, innerServer, Ct, keyType: "chacha20-poly1305");
        await using var services = Create(outer.Configure, inner.Configure, EnvelopeFormat.ChaCha20Poly1305);
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();

        var sealedOnce = await encryptor.EncryptAsync(Plaintext, Inner, Ct);
        var sealedTwice = await encryptor.EncryptAsync(sealedOnce, Outer, Ct);

        // Whoever opens the outer layer gets only the inner envelope.
        using var opened = await encryptor.DecryptAsync(sealedTwice, Outer, Ct);
        Assert.Equal(sealedOnce, opened.Span.ToArray());
        Assert.Equal(
            (EnvelopeFormat.Aes256Gcm, EnvelopeFormat.ChaCha20Poly1305),
            (EnvelopeReader.Read(sealedTwice).AlgorithmId, EnvelopeReader.Read(opened.Span).AlgorithmId));
        using var plaintext = await encryptor.DecryptAsync(opened.Memory, Inner, Ct);
        Assert.Equal(Plaintext, plaintext.Span.ToArray());

        // Without its KMS the inner layer stays sealed.
        await inner.RevokeTokenAsync(Ct);
        await Assert.ThrowsAsync<KeyProviderException>(() => encryptor.DecryptAsync(opened.Memory, Inner, Ct));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Reencrypt_Records_When_Policy_Moves_To_ChaCha20(string server)
    {
        using var aes = await TransitRole.CreateAsync(stand, server, Ct);
        using var chacha = await TransitRole.CreateAsync(stand, server, Ct, keyType: "chacha20-poly1305");
        await using var before = Create(aes.Configure, chacha.Configure, EnvelopeFormat.ChaCha20Poly1305);
        var original = await before.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(Plaintext, Outer, Ct);

        // The same purpose now writes through the second key and still reads the first one.
        await using var after = Create(aes.Configure, chacha.Configure, EnvelopeFormat.ChaCha20Poly1305, isOuterMoved: true);
        var migrator = after.GetRequiredService<IEnvelopeMigrator>();
        var single = await migrator.MigrateAsync(original, Outer, Ct);
        var batch = await migrator.MigrateBatchAsync([new(original, Outer), new(original, Outer), new(single.Envelope, Outer)], Ct);

        Assert.Equal(MigrationAction.Reencrypted, single.Action);
        Assert.Equal(
            [MigrationAction.Reencrypted, MigrationAction.Reencrypted, MigrationAction.Unchanged],
            batch.Select(static x => x.Result?.Action));
        await aes.RevokeTokenAsync(Ct);
        foreach (var envelope in batch.Select(static x => x.Result!.Value.Envelope).Append(single.Envelope))
        {
            using var plaintext = await after.GetRequiredService<IEnvelopeEncryptor>().DecryptAsync(envelope, Outer, Ct);
            Assert.Equal(Plaintext, plaintext.Span.ToArray());
        }
    }

    private static ServiceProvider Create(
        Action<VaultTransitOptions> outer, Action<VaultTransitOptions> inner, int innerAlgorithm, bool isOuterMoved = false)
    {
        var outerRoute = new RouteOptions { ProviderId = "kms-outer", KeyId = TransitRole.KeyId };
        var innerRoute = new RouteOptions { ProviderId = "kms-inner", KeyId = TransitRole.KeyId, AlgorithmId = innerAlgorithm };
        var outerPolicy = new PolicyOptions { Purpose = Outer.Purpose, Write = isOuterMoved ? innerRoute : outerRoute };
        outerPolicy.Read.Add(outerRoute);
        return new ServiceCollection()
            .AddKeyshiftVaultTransit("kms-outer", outer)
            .AddKeyshiftVaultTransit("kms-inner", inner)
            .AddKeyshift(options =>
            {
                options.Policies.Add(outerPolicy);
                options.Policies.Add(new PolicyOptions { Purpose = Inner.Purpose, Write = innerRoute });
            })
            .BuildServiceProvider();
    }
}
