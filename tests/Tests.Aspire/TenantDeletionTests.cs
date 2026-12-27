using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>The order of steps from docs/operations/tenant-deletion.md on the real servers.</summary>
public sealed class TenantDeletionTests(StandFixture stand)
{
    private const string Purpose = "profile.email";

    private static readonly byte[] Plaintext = [1, 2, 3];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("vault", true)]
    [InlineData("vault", false)]
    [InlineData("openbao", true)]
    [InlineData("openbao", false)]
    public async Task Should_Lose_Only_Records_Of_Tenant_When_Its_Key_Is_Deleted(string server, bool contextBinding)
    {
        await using var app = await TenantApp.CreateAsync(stand, server, contextBinding);
        var (leaving, staying) = (Guid.NewGuid(), Guid.NewGuid());
        await app.Admin.CreateKeyAsync(app.GetKeyName(leaving), Ct);
        await app.Admin.CreateKeyAsync(app.GetKeyName(staying), Ct);
        EnvelopeBatchItem[] items =
        [
            await app.EncryptAsync(leaving, "profile-1"),
            await app.EncryptAsync(staying, "profile-2"),
            await app.EncryptAsync(leaving, "profile-3"),
        ];

        // An old version must not survive either.
        await app.Admin.RotateKeyAsync(app.GetKeyName(leaving), Ct);
        await app.Admin.AllowKeyDeletionAsync(app.GetKeyName(leaving), Ct);
        await app.Admin.DeleteKeyAsync(app.GetKeyName(leaving), Ct);

        var read = await Assert.ThrowsAsync<KeyProviderException>(() => app.ReadAsync(items[0]));
        var write = await Assert.ThrowsAsync<KeyProviderException>(() => app.EncryptAsync(leaving, "profile-4"));
        using var batch = await app.Encryptor.DecryptBatchAsync(items, Ct);

        Assert.Equal((KeyshiftErrorCode.ProviderRejected, false), (read.Code, read.IsTransient));
        Assert.Equal((KeyshiftErrorCode.KeyUnavailable, false), (write.Code, write.IsTransient));
        Assert.False(await app.Admin.KeyExistsAsync(app.GetKeyName(leaving), Ct));
        Assert.Equal([false, true, false], batch.Select(static x => x.IsSuccess));
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, batch[0].Error!.Code);
        Assert.Equal(Plaintext, batch[1].Plaintext!.Span.ToArray());
        Assert.Equal(Plaintext, await app.ReadAsync(items[1]));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Create_Key_Again_When_Role_Has_Create_Permission(string server)
    {
        await using var app = await TenantApp.CreateAsync(stand, server, contextBinding: true, "create", "update");
        var tenant = Guid.NewGuid();
        await app.Admin.CreateKeyAsync(app.GetKeyName(tenant), Ct);
        var old = await app.EncryptAsync(tenant, "profile-1");
        await app.Admin.AllowKeyDeletionAsync(app.GetKeyName(tenant), Ct);
        await app.Admin.DeleteKeyAsync(app.GetKeyName(tenant), Ct);

        var created = await app.EncryptAsync(tenant, "profile-2");

        // The new key has the same name, but it does not open the old records.
        Assert.True(await app.Admin.KeyExistsAsync(app.GetKeyName(tenant), Ct));
        Assert.Equal(Plaintext, await app.ReadAsync(created));
        await Assert.ThrowsAsync<KeyProviderException>(() => app.ReadAsync(old));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Restore_Access_When_Key_Was_Only_Denied(string server)
    {
        await using var app = await TenantApp.CreateAsync(stand, server, contextBinding: true);
        var (leaving, staying) = (Guid.NewGuid(), Guid.NewGuid());
        await app.Admin.CreateKeyAsync(app.GetKeyName(leaving), Ct);
        await app.Admin.CreateKeyAsync(app.GetKeyName(staying), Ct);
        var left = await app.EncryptAsync(leaving, "profile-1");
        var stayed = await app.EncryptAsync(staying, "profile-2");

        await app.SetDeniedAsync(leaving);
        var read = await Assert.ThrowsAsync<KeyProviderException>(() => app.ReadAsync(left));
        var write = await Assert.ThrowsAsync<KeyProviderException>(() => app.EncryptAsync(leaving, "profile-3"));
        var other = await app.ReadAsync(stayed);
        await app.SetDeniedAsync();

        Assert.Equal((KeyshiftErrorCode.KeyUnavailable, KeyshiftErrorCode.KeyUnavailable), (read.Code, write.Code));
        Assert.Equal(Plaintext, other);
        Assert.Equal(Plaintext, await app.ReadAsync(left));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Keep_Key_When_Deletion_Is_Not_Allowed(string server)
    {
        await using var app = await TenantApp.CreateAsync(stand, server, contextBinding: true);
        var tenant = Guid.NewGuid();
        await app.Admin.CreateKeyAsync(app.GetKeyName(tenant), Ct);
        var record = await app.EncryptAsync(tenant, "profile-1");

        await Assert.ThrowsAsync<HttpRequestException>(() => app.Admin.DeleteKeyAsync(app.GetKeyName(tenant), Ct));

        Assert.Equal(Plaintext, await app.ReadAsync(record));
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Keep_Old_Copy_Readable_When_Record_Was_Moved_From_Shared_Key(string server)
    {
        await using var app = await TenantApp.CreateAsync(stand, server, contextBinding: true);
        var tenant = Guid.NewGuid();
        await app.Admin.CreateKeyAsync(app.SharedKeyName, Ct);
        await app.Admin.CreateKeyAsync(app.GetKeyName(tenant), Ct);
        var copyInBackup = await app.EncryptWithSharedKeyAsync(tenant, "profile-1");
        var moved = copyInBackup with
        {
            Envelope = (await app.Migrator.MigrateAsync(copyInBackup.Envelope, copyInBackup.Context, Ct)).Envelope,
        };
        Assert.Equal(Plaintext, await app.ReadAsync(moved));

        await app.Admin.AllowKeyDeletionAsync(app.GetKeyName(tenant), Ct);
        await app.Admin.DeleteKeyAsync(app.GetKeyName(tenant), Ct);

        await Assert.ThrowsAsync<KeyProviderException>(() => app.ReadAsync(moved));
        Assert.Equal(Plaintext, await app.ReadAsync(copyInBackup));
    }

    /// <summary>An application with a key per tenant. Its role covers the keys of all tenants by prefix, as in the guide.</summary>
    private sealed class TenantApp : IAsyncDisposable
    {
        private readonly string _prefix = $"tenants-{Guid.NewGuid():N}-";
        private readonly string[] _encrypt;
        private readonly ServiceProvider _services;
        private readonly ServiceProvider _sharedKeyServices;

        private TenantApp(StandFixture stand, string server, TransitAdmin admin, bool contextBinding, string[] encrypt)
        {
            Admin = admin;
            _encrypt = encrypt;
            TokenFile = Path.Combine(stand.RuntimeDirectory, server, $"{_prefix}app.token");
            _services = CreateServices("profile-{tenant}", TenantMode.KeyTemplate);
            _sharedKeyServices = CreateServices("profile-shared", TenantMode.Any);

            ServiceProvider CreateServices(string writeKeyId, TenantMode mode) => new ServiceCollection()
                .AddKeyshiftVaultTransit("kms", options =>
                {
                    options.Address = stand.GetAddress(server);
                    options.CaCertificateFile = stand.GetCaCertificateFile(server);
                    options.CertificateRevocationMode = X509RevocationMode.NoCheck;
                    options.TokenFile = TokenFile;
                    options.Keys.Add(CreateKey("profile-{tenant}", $"{_prefix}{{tenant}}"));
                    options.Keys.Add(CreateKey("profile-shared", SharedKeyName));
                })
                .AddKeyshift(options => options.Policies.Add(new PolicyOptions
                {
                    Purpose = Purpose,
                    Tenants = new TenantOptions { Mode = mode },
                    Write = new RouteOptions { ProviderId = "kms", KeyId = writeKeyId },
                    Read = { new RouteOptions { ProviderId = "kms", KeyId = "profile-shared" } },
                }))
                .BuildServiceProvider();

            VaultTransitKeyOptions CreateKey(string keyId, string keyName) =>
                new() { KeyId = keyId, TransitKeyName = keyName, ContextBinding = contextBinding };
        }

        public TransitAdmin Admin { get; }

        public IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

        public IEnvelopeMigrator Migrator => _services.GetRequiredService<IEnvelopeMigrator>();

        public string SharedKeyName => $"{_prefix}shared";

        private string TokenFile { get; }

        /// <param name="stand">Running stand.</param>
        /// <param name="server">Name of the server.</param>
        /// <param name="contextBinding">Whether the keys are bound to the context.</param>
        /// <param name="encrypt">Capabilities on <c>encrypt</c>, only <c>update</c> by default.</param>
        public static async Task<TenantApp> CreateAsync(
            StandFixture stand, string server, bool contextBinding, params string[] encrypt)
        {
            var app = new TenantApp(
                stand, server, await stand.CreateAdminAsync(server, Ct), contextBinding, encrypt is [] ? ["update"] : encrypt);
            await app.SetDeniedAsync();
            await TransitAdmin.WriteTokenFileAsync(app.TokenFile, await app.Admin.CreateTokenAsync(app._prefix, Ct), Ct);
            return app;
        }

        public string GetKeyName(Guid tenant) => $"{_prefix}{tenant:N}";

        /// <summary>Rewrites the policy of the application: everything except the keys of the given tenants.</summary>
        public Task SetDeniedAsync(params Guid[] tenants)
        {
            var encrypt = string.Join(", ", _encrypt.Select(static x => $"\"{x}\""));
            string[] rules =
            [
                $$"""path "transit/encrypt/{{_prefix}}*" { capabilities = [{{encrypt}}] }""",
                $$"""path "transit/decrypt/{{_prefix}}*" { capabilities = ["update"] }""",
                .. tenants.SelectMany(x => new[]
                {
                    $$"""path "transit/encrypt/{{GetKeyName(x)}}" { capabilities = ["deny"] }""",
                    $$"""path "transit/decrypt/{{GetKeyName(x)}}" { capabilities = ["deny"] }""",
                }),
            ];
            return Admin.WritePolicyAsync(_prefix, string.Join('\n', rules), Ct);
        }

        public Task<EnvelopeBatchItem> EncryptAsync(Guid tenant, string resourceId) =>
            EncryptAsync(Encryptor, tenant, resourceId);

        /// <summary>A record from the time when all tenants had one key.</summary>
        public Task<EnvelopeBatchItem> EncryptWithSharedKeyAsync(Guid tenant, string resourceId) =>
            EncryptAsync(_sharedKeyServices.GetRequiredService<IEnvelopeEncryptor>(), tenant, resourceId);

        public async Task<byte[]> ReadAsync(EnvelopeBatchItem item)
        {
            using var plaintext = await Encryptor.DecryptAsync(item.Envelope, item.Context, Ct);
            return plaintext.Span.ToArray();
        }

        public async ValueTask DisposeAsync()
        {
            Admin.Dispose();
            await _services.DisposeAsync();
            await _sharedKeyServices.DisposeAsync();
        }

        private static async Task<EnvelopeBatchItem> EncryptAsync(IEnvelopeEncryptor encryptor, Guid tenant, string resourceId)
        {
            var context = EncryptionContext.Create(tenant, Purpose, resourceId);
            return new EnvelopeBatchItem(await encryptor.EncryptAsync(Plaintext, context, Ct), context);
        }
    }
}
