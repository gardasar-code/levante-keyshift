using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Samples.SearchDemo;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;
using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

public sealed class SearchIndexTests(StandFixture stand)
{
    private const string Purpose = "profile.email";

    private static readonly Guid Tenant = Guid.NewGuid();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>The role can do nothing with the index keys except <c>hmac</c>.</summary>
    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Satisfy_Contract_When_Role_Has_Only_Hmac(string server)
    {
        await using var app = await Application.CreateAsync(stand, server, TenantMode.Any);

        await new KeyWrappingProviderContract(app.Provider, "unused", "missing").VerifySearchIndexAsync(
            "index-v1", "index-v2", x => app.Admin.RotateKeyAsync(app.GetKeyName("index-v1"), x), Ct);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Fail_When_First_Version_Or_Permission_Is_Lost(string server)
    {
        await using var app = await Application.CreateAsync(stand, server, TenantMode.Any);
        var context = SearchIndexContext.Create(Tenant, Purpose, "v1");
        await app.Indexer.ComputeAsync(new byte[1], context, Ct);

        // Another version would give another index and hide every stored record.
        await app.Admin.RotateKeyAsync(app.GetKeyName("index-v1"), Ct);
        await app.Admin.SetMinDecryptionVersionAsync(app.GetKeyName("index-v1"), 2, Ct);
        var lost = await Assert.ThrowsAsync<KeyProviderException>(() => app.Indexer.ComputeAsync(new byte[1], context, Ct));
        Assert.Equal(KeyshiftErrorCode.ProviderRejected, lost.Code);

        // The role of the application may encrypt with the data key but not use it as an index key.
        var denied = await Assert.ThrowsAsync<KeyProviderException>(
            () => ((IIndexKeyProvider)app.Provider).ComputeIndexBatchAsync("data", [new byte[32]], Ct));
        Assert.Equal(KeyshiftErrorCode.KeyUnavailable, denied.Code);
    }

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Lose_Only_One_Tenant_When_Its_Index_Key_Is_Deleted(string server)
    {
        var other = Guid.NewGuid();
        await using var app = await Application.CreateAsync(stand, server, TenantMode.KeyTemplate, Tenant, other);
        var value = "user@example.invalid"u8.ToArray();
        var context = SearchIndexContext.Create(Tenant, Purpose, "v1");
        var otherContext = SearchIndexContext.Create(other, Purpose, "v1");
        await app.Indexer.ComputeAsync(value, context, Ct);
        var before = await app.Indexer.ComputeAsync(value, otherContext, Ct);

        await app.Admin.AllowKeyDeletionAsync(app.GetKeyName($"index-v1-{Tenant:N}"), Ct);
        await app.Admin.DeleteKeyAsync(app.GetKeyName($"index-v1-{Tenant:N}"), Ct);

        await Assert.ThrowsAsync<KeyProviderException>(() => app.Indexer.ComputeAsync(value, context, Ct));
        Assert.Equal(before, await app.Indexer.ComputeAsync(value, otherContext, Ct));
    }

    /// <summary>
    /// The stages of docs/operations/search.md with writers that never stop. The instances of two neighboring stages work together, as
    /// during a release.
    /// </summary>
    [Fact]
    public async Task Should_Keep_Emails_Findable_And_Unique_When_Index_Key_Is_Replaced_Under_Load()
    {
        await using var app = await Application.CreateAsync(stand, "vault", TenantMode.Any);
        await using var database = NpgsqlDataSource.Create(await stand.CreateDatabaseAsync(Ct));
        await ProfileDirectory.CreateTableAsync(database, Ct);
        ProfileDirectory At(IndexStage stage) => new(database, app.Encryptor, app.Indexer, stage);
        await WriteAsync(0, At(IndexStage.First), At(IndexStage.First));

        await ProfileDirectory.AddSecondColumnAsync(database, Ct);
        await WriteAsync(1, At(IndexStage.First), At(IndexStage.Both));

        // Every instance writes both columns from here on.
        var writes = WriteAsync(2, At(IndexStage.Both), At(IndexStage.Both));
        while (await At(IndexStage.Both).RebuildAsync(Ct) > 0)
        {
        }

        await writes;
        Assert.Equal(0, await At(IndexStage.Both).RebuildAsync(Ct));
        await ProfileDirectory.CreateSecondIndexAsync(database, Ct);
        await WriteAsync(3, At(IndexStage.Both), At(IndexStage.Switched));
        await ProfileDirectory.DropFirstIndexAsync(database, Ct);
        await WriteAsync(4, At(IndexStage.Switched), At(IndexStage.Second));
        await ProfileDirectory.DropFirstColumnAsync(database, Ct);

        var profiles = At(IndexStage.Second);
        for (var round = 0; round < 5; round++)
        {
            for (var i = 0; i < 6; i++)
            {
                Assert.Equal(GetEmail(round, i), (await profiles.FindAsync(Tenant, GetEmail(round, i), Ct))?.Email);
                Assert.Null(await profiles.AddAsync(Tenant, GetEmail(round, i).ToUpperInvariant(), Ct));
            }
        }

        await using var command = database.CreateCommand("SELECT count(*) FROM profiles");
        Assert.Equal(30L, await command.ExecuteScalarAsync(Ct));
    }

    /// <summary>The value left by an instance of the previous release is not empty, so a check for NULL would not find it.</summary>
    [Fact]
    public async Task Should_Correct_Stale_Index_When_Previous_Release_Changed_Email_Last()
    {
        await using var app = await Application.CreateAsync(stand, "vault", TenantMode.Any);
        await using var database = NpgsqlDataSource.Create(await stand.CreateDatabaseAsync(Ct));
        await ProfileDirectory.CreateTableAsync(database, Ct);
        await ProfileDirectory.AddSecondColumnAsync(database, Ct);
        var previous = new ProfileDirectory(database, app.Encryptor, app.Indexer, IndexStage.First);
        var current = new ProfileDirectory(database, app.Encryptor, app.Indexer, IndexStage.Both);
        var next = new ProfileDirectory(database, app.Encryptor, app.Indexer, IndexStage.Switched);
        await current.AddAsync(Tenant, "old@example.invalid", Ct);
        var profile = (await previous.FindAsync(Tenant, "old@example.invalid", Ct))!;
        Assert.True(await previous.TryChangeAsync(profile, "new@example.invalid", Ct));
        Assert.Null(await next.FindAsync(Tenant, "new@example.invalid", Ct));

        Assert.Equal(1, await current.RebuildAsync(Ct));

        Assert.Equal(0, await current.RebuildAsync(Ct));
        Assert.Equal(profile.Id, (await next.FindAsync(Tenant, "new@example.invalid", Ct))?.Id);
        Assert.Null(await next.FindAsync(Tenant, "old@example.invalid", Ct));
    }

    /// <summary>The last release leaves old values in the first column. A unique index on it would refuse the email they came from.</summary>
    [Fact]
    public async Task Should_Accept_Free_Email_When_Next_Release_Wrote_Only_New_Index()
    {
        await using var app = await Application.CreateAsync(stand, "vault", TenantMode.Any);
        await using var database = NpgsqlDataSource.Create(await stand.CreateDatabaseAsync(Ct));
        await ProfileDirectory.CreateTableAsync(database, Ct);
        await ProfileDirectory.AddSecondColumnAsync(database, Ct);
        await ProfileDirectory.CreateSecondIndexAsync(database, Ct);
        await ProfileDirectory.DropFirstIndexAsync(database, Ct);
        var previous = new ProfileDirectory(database, app.Encryptor, app.Indexer, IndexStage.Switched);
        var next = new ProfileDirectory(database, app.Encryptor, app.Indexer, IndexStage.Second);
        await previous.AddAsync(Tenant, "old@example.invalid", Ct);
        var profile = (await next.FindAsync(Tenant, "old@example.invalid", Ct))!;
        Assert.True(await next.TryChangeAsync(profile, "new@example.invalid", Ct));

        Assert.NotNull(await previous.AddAsync(Tenant, "old@example.invalid", Ct));
        Assert.Null(await previous.AddAsync(Tenant, "new@example.invalid", Ct));
    }

    [Fact]
    public async Task Should_Not_Return_Record_When_Index_Was_Moved_To_It()
    {
        await using var app = await Application.CreateAsync(stand, "openbao", TenantMode.Any);
        await using var database = NpgsqlDataSource.Create(await stand.CreateDatabaseAsync(Ct));
        await ProfileDirectory.CreateTableAsync(database, Ct);
        var profiles = new ProfileDirectory(database, app.Encryptor, app.Indexer, IndexStage.First);
        await profiles.AddAsync(Tenant, "victim@example.invalid", Ct);
        await profiles.AddAsync(Tenant, "attacker@example.invalid", Ct);
        await using (var command = database.CreateCommand("""
            DROP INDEX profiles_email;
            UPDATE profiles SET email_index = (SELECT email_index FROM profiles ORDER BY id LIMIT 1);
            """))
        {
            await command.ExecuteNonQueryAsync(Ct);
        }

        var found = new[]
        {
            await profiles.FindAsync(Tenant, "victim@example.invalid", Ct),
            await profiles.FindAsync(Tenant, "attacker@example.invalid", Ct),
        };

        // One index now selects both records, the other one selects nothing. The wrong email never comes back.
        Assert.Single(found, static x => x is not null);
        Assert.All(found.Zip(["victim@example.invalid", "attacker@example.invalid"]), static x => Assert.True(x.First is null || x.First.Email == x.Second));
    }

    private static string GetEmail(int round, int index) => $"new-{round}-{index}@example.invalid";

    /// <summary>Two instances add the same emails and then change them at the same time. Exactly one of them wins each time.</summary>
    private static async Task WriteAsync(int round, ProfileDirectory first, ProfileDirectory second)
    {
        for (var i = 0; i < 6; i++)
        {
            var email = $"old-{round}-{i}@example.invalid";
            var added = await Task.WhenAll(first.AddAsync(Tenant, email, Ct), second.AddAsync(Tenant, email.ToUpperInvariant(), Ct));
            Assert.Single(added, static x => x is not null);

            var profile = (await first.FindAsync(Tenant, email, Ct))!;
            Assert.NotNull(await second.FindAsync(Tenant, email, Ct));
            var changed = await Task.WhenAll(
                first.TryChangeAsync(profile, GetEmail(round, i), Ct), second.TryChangeAsync(profile, GetEmail(round, i), Ct));
            Assert.Single(changed, static x => x);
        }
    }

    /// <summary>The keys and the role of one test: a data key and two index keys.</summary>
    private sealed class Application : IAsyncDisposable
    {
        private readonly string _suffix = $"-{Guid.NewGuid():N}";
        private readonly ServiceProvider _services;

        private Application(StandFixture stand, string server, TransitAdmin admin, TenantMode mode)
        {
            Admin = admin;
            TokenFile = Path.Combine(stand.RuntimeDirectory, server, $"search{_suffix}.token");
            var template = mode == TenantMode.KeyTemplate ? "-{tenant}" : "";
            _services = new ServiceCollection()
                .AddKeyshiftVaultTransit("kms", options =>
                {
                    options.Address = stand.GetAddress(server);
                    options.CaCertificateFile = stand.GetCaCertificateFile(server);
                    options.CertificateRevocationMode = X509RevocationMode.NoCheck;
                    options.TokenFile = TokenFile;
                    foreach (var key in (string[])["data", "index-v1", "index-v2"])
                    {
                        options.Keys.Add(new VaultTransitKeyOptions { KeyId = key + template, TransitKeyName = GetKeyName(key + template) });
                    }
                })
                .AddKeyshift(options =>
                {
                    var policy = new PolicyOptions
                    {
                        Purpose = Purpose,
                        Write = new RouteOptions { ProviderId = "kms", KeyId = "data" + template },
                    };
                    policy.Tenants.Mode = mode;
                    policy.Indexes.Add(new SearchIndexOptions { Name = "v1", ProviderId = "kms", KeyId = "index-v1" + template });
                    policy.Indexes.Add(new SearchIndexOptions { Name = "v2", ProviderId = "kms", KeyId = "index-v2" + template });
                    options.Policies.Add(policy);
                })
                .BuildServiceProvider();
        }

        public TransitAdmin Admin { get; }

        public IKeyWrappingProvider Provider => _services.GetRequiredService<IKeyWrappingProvider>();

        public IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

        public ISearchIndexer Indexer => _services.GetRequiredService<ISearchIndexer>();

        private string TokenFile { get; }

        public static async Task<Application> CreateAsync(StandFixture stand, string server, TenantMode mode, params Guid[] tenants)
        {
            var app = new Application(stand, server, await stand.CreateAdminAsync(server, Ct), mode);
            var policies = new List<string>();
            foreach (var tenant in tenants is [] ? [""] : tenants.Select(static x => $"-{x:N}"))
            {
                await app.Admin.CreateKeyAsync(app.GetKeyName("data" + tenant), Ct);
                policies.Add(TransitAdmin.CreatePolicy(app.GetKeyName("data" + tenant), "encrypt", "decrypt"));
                foreach (var key in (string[])["index-v1", "index-v2"])
                {
                    await app.Admin.CreateIndexKeyAsync(app.GetKeyName(key + tenant), Ct);
                    policies.Add(TransitAdmin.CreatePolicy(app.GetKeyName(key + tenant), "hmac"));
                }
            }

            await app.Admin.WritePolicyAsync($"search{app._suffix}", string.Join('\n', policies), Ct);
            await TransitAdmin.WriteTokenFileAsync(app.TokenFile, await app.Admin.CreateTokenAsync($"search{app._suffix}", Ct), Ct);
            return app;
        }

        /// <summary>Name in Transit of a logical key.</summary>
        public string GetKeyName(string keyId) => keyId + _suffix;

        public async ValueTask DisposeAsync()
        {
            await _services.DisposeAsync();
            Admin.Dispose();
        }
    }
}
