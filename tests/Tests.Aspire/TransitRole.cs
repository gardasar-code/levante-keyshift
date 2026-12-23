using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>The test's own key on one server, policy and token file.</summary>
internal sealed class TransitRole : IDisposable
{
    public const string KeyId = "profile-key";

    private readonly StandFixture _stand;
    private readonly string _policy;

    private TransitRole(StandFixture stand, string server, string keyName, TransitAdmin admin)
    {
        _stand = stand;
        _policy = $"test-{keyName}";
        Server = server;
        KeyName = keyName;
        Admin = admin;
        TokenFile = Path.Combine(stand.RuntimeDirectory, server, $"{keyName}.token");
    }

    public string Server { get; }

    public string KeyName { get; }

    public TransitAdmin Admin { get; }

    public string TokenFile { get; }

    public bool ContextBinding { get; init; }

    public static async Task<TransitRole> CreateAsync(
        StandFixture stand,
        string server,
        CancellationToken ct,
        bool contextBinding = true,
        string? keyName = null,
        string keyType = "aes256-gcm96",
        params string[] operations)
    {
        var admin = await stand.CreateAdminAsync(server, ct);
        var role = new TransitRole(stand, server, keyName ?? $"key-{Guid.NewGuid():N}", admin) { ContextBinding = contextBinding };
        await admin.CreateKeyAsync(role.KeyName, ct, keyType);
        await role.SetOperationsAsync(ct, operations is [] ? ["encrypt", "decrypt"] : operations);
        await role.IssueTokenAsync(ct);
        return role;
    }

    public Task SetOperationsAsync(CancellationToken ct, params string[] operations) =>
        Admin.WritePolicyAsync(_policy, TransitAdmin.CreatePolicy(KeyName, operations), ct);

    public async Task IssueTokenAsync(CancellationToken ct) =>
        await TransitAdmin.WriteTokenFileAsync(TokenFile, await Admin.CreateTokenAsync(_policy, ct), ct);

    public Task RevokeTokenAsync(CancellationToken ct) => Admin.RevokeTokenAsync(File.ReadAllText(TokenFile), ct);

    public void Configure(VaultTransitOptions options)
    {
        options.Address = _stand.GetAddress(Server);
        options.CaCertificateFile = _stand.GetCaCertificateFile(Server);
        options.CertificateRevocationMode = X509RevocationMode.NoCheck;
        options.TokenFile = TokenFile;
        options.TokenRefreshInterval = TimeSpan.FromHours(1);
        options.Keys.Add(new VaultTransitKeyOptions { KeyId = KeyId, TransitKeyName = KeyName, ContextBinding = ContextBinding });
    }

    public void ConfigureForMigration(VaultTransitOptions options)
    {
        Configure(options);
        options.EnableRewrap = true;
    }

    public void Dispose() => Admin.Dispose();
}
