using System.Text;
using Levante.Keyshift.Samples.CustomAdapter;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>The adapter in an application: registration, checks at startup and the life of a record.</summary>
public sealed class RegistrationTests
{
    [Fact]
    public async Task Should_Read_And_Migrate_Record_When_Key_Is_Rotated()
    {
        var ct = TestContext.Current.CancellationToken;
        using var stand = new KeyFileStand();
        using var host = CreateHost(stand.Configure, KeyFileStand.CreatePolicy());
        await host.StartAsync(ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        var migrator = host.Services.GetRequiredService<IEnvelopeMigrator>();
        var context = EncryptionContext.Create(Guid.NewGuid(), "sample", "record-1");
        var data = Encoding.UTF8.GetBytes("user@example.invalid");

        var old = await encryptor.EncryptAsync(data, context, ct);
        Assert.Equal(MigrationAction.Unchanged, (await migrator.MigrateAsync(old, context, ct)).Action);

        stand.Rotate();
        var migrated = await migrator.MigrateAsync(old, context, ct);
        var repeated = await migrator.MigrateAsync(migrated.Envelope, context, ct);

        // A record written after the rotation already uses the new version.
        var fresh = await encryptor.EncryptAsync(data, context, ct);
        Assert.Equal(MigrationAction.Unchanged, (await migrator.MigrateAsync(fresh, context, ct)).Action);

        Assert.Equal(MigrationAction.Rewrapped, migrated.Action);
        Assert.Equal(MigrationAction.Unchanged, repeated.Action);
        foreach (var envelope in new[] { old, migrated.Envelope, fresh })
        {
            using var plaintext = await encryptor.DecryptAsync(envelope, context, ct);
            Assert.Equal(data, plaintext.Span.ToArray());
        }

        await host.StopAsync(ct);
    }

    [Theory]
    [InlineData("", "profile-key", "KeysFile must be a full path.")]
    [InlineData("keys.txt", "profile-key", "KeysFile must be a full path.")]
    [InlineData(null, null, "KeyIds contains no keys.")]
    [InlineData(null, "Profile_Key", "KeyIds contains a name that does not match [a-z][a-z0-9-]{0,62}.")]
    public async Task Should_Not_Start_When_Options_Are_Invalid(string? file, string? keyId, string error)
    {
        using var stand = new KeyFileStand();
        using var host = CreateHost(
            x =>
            {
                x.KeysFile = file ?? stand.KeysFile;
                if (keyId is not null)
                {
                    x.KeyIds.Add(keyId);
                }
            },
            KeyFileStand.CreatePolicy());

        var exception = await Assert.ThrowsAnyAsync<Exception>(() => host.StartAsync(TestContext.Current.CancellationToken));

        // The host runs two checks at startup, the options and the policies, and both report the invalid options.
        var failures = exception is AggregateException all ? [.. all.InnerExceptions] : new[] { exception };
        Assert.All(failures, x => Assert.Equal([error], Assert.IsType<OptionsValidationException>(x).Failures));
    }

    /// <summary>The other keys are a name without a tenant and a name that only looks like the one of a tenant.</summary>
    [Theory]
    [InlineData("missing")]
    [InlineData("profile-{tenant}")]
    [InlineData("data-{tenant}")]
    [InlineData("data-{tenant}-old")]
    [InlineData("info-{tenant}-new")]
    public async Task Should_Not_Start_When_Policy_Uses_Unknown_Key(string keyId)
    {
        using var stand = new KeyFileStand();
        var policy = KeyFileStand.CreatePolicy(keyId);
        policy.Tenants.Mode = keyId.Contains("{tenant}", StringComparison.Ordinal) ? TenantMode.KeyTemplate : TenantMode.Any;
        using var host = CreateHost(
            x =>
            {
                stand.Configure(x);
                x.KeyIds.Add("data-" + new string('x', 32));
                x.KeyIds.Add("data-" + new string('0', 32) + "-new");
            },
            policy);

        var exception = await Assert.ThrowsAsync<OptionsValidationException>(
            () => host.StartAsync(TestContext.Current.CancellationToken));

        Assert.StartsWith("LKS5219", Assert.Single(exception.Failures), StringComparison.Ordinal);
    }

    /// <summary>One tenant with a key is enough for a template. The key of another tenant is found missing on the call.</summary>
    [Fact]
    public async Task Should_Use_Key_Of_Tenant_When_Policy_Has_Template()
    {
        var ct = TestContext.Current.CancellationToken;
        var tenant = Guid.NewGuid();
        var keyId = $"data-{tenant:N}";
        using var stand = new KeyFileStand();
        stand.Rotate(keyId);
        var policy = KeyFileStand.CreatePolicy("data-{tenant}");
        policy.Tenants.Mode = TenantMode.KeyTemplate;
        using var host = CreateHost(
            x =>
            {
                x.KeysFile = stand.KeysFile;
                x.KeyIds.Add(keyId);
            },
            policy);
        await host.StartAsync(ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();

        var envelope = await encryptor.EncryptAsync(new byte[] { 1 }, EncryptionContext.Create(tenant, "sample", "1"), ct);
        var exception = await Assert.ThrowsAsync<KeyProviderException>(
            () => encryptor.EncryptAsync(new byte[] { 1 }, EncryptionContext.Create(Guid.NewGuid(), "sample", "1"), ct));

        Assert.NotEmpty(envelope);
        Assert.Equal(KeyshiftErrorCode.KeyUnavailable, exception.Code);
        await host.StopAsync(ct);
    }

    private static IHost CreateHost(Action<LocalFileKmsOptions> configure, PolicyOptions policy)
    {
        var builder = Host.CreateEmptyApplicationBuilder(settings: null);
        builder.Services.AddKeyshiftLocalFileKms(KeyFileStand.ProviderId, configure);
        builder.Services.AddKeyshift(x => x.Policies.Add(policy));
        return builder.Build();
    }
}
