using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>
/// <c>X-Vault-Namespace</c> on OpenBao. Vault has namespaces only in Enterprise, so they are not checked there.
/// </summary>
public sealed class NamespaceTests(StandFixture stand)
{
    private const string Server = "openbao";

    private static readonly byte[] Plaintext = [1, 2, 3];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Use_Key_From_Namespace_When_Namespace_Is_Configured()
    {
        var space = await CreateNamespaceAsync(nested: false);
        await using var host = new KeyshiftHost(("kms", x => space.Configure(x, space.Path)));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Fact]
    public async Task Should_Deny_When_Key_Is_In_Namespace_And_Namespace_Is_Not_Configured()
    {
        var space = await CreateNamespaceAsync(nested: false);
        await using var host = new KeyshiftHost(("kms", x => space.Configure(x, null)));

        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct));

        Assert.Equal((KeyshiftErrorCode.KeyUnavailable, false), (error.Code, error.IsTransient));
    }

    [Theory]
    [InlineData("")]
    [InlineData("/")]
    public async Task Should_Use_Key_From_Nested_Namespace_When_Full_Path_Is_Configured(string suffix)
    {
        var space = await CreateNamespaceAsync(nested: true);
        await using var host = new KeyshiftHost(("kms", x => space.Configure(x, space.Path + suffix)));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    /// <summary>A namespace per test: Transit, key, policy and token exist only inside it.</summary>
    private async Task<Space> CreateNamespaceAsync(bool nested)
    {
        var path = $"ns-{Guid.NewGuid():N}";
        using (var root = await stand.CreateAdminAsync(Server, Ct))
        {
            await root.CreateNamespaceAsync(path, Ct);
        }

        if (nested)
        {
            using var parent = await stand.CreateAdminAsync(Server, Ct, path);
            await parent.CreateNamespaceAsync("child", Ct);
            path += "/child";
        }

        using var admin = await stand.CreateAdminAsync(Server, Ct, path);
        await admin.EnableTransitAsync(Ct);
        await admin.CreateKeyAsync(TransitServerResource.KeyName, Ct);
        await admin.WritePolicyAsync(
            "app", TransitAdmin.CreatePolicy(TransitServerResource.KeyName, "encrypt", "decrypt"), Ct);
        var tokenFile = Path.Combine(stand.RuntimeDirectory, Server, $"{Guid.NewGuid():N}.token");
        await TransitAdmin.WriteTokenFileAsync(tokenFile, await admin.CreateTokenAsync("app", Ct), Ct);
        return new Space(stand, path, tokenFile);
    }

    private sealed record Space(StandFixture Stand, string Path, string TokenFile)
    {
        public void Configure(VaultTransitOptions options, string? @namespace)
        {
            options.Address = Stand.GetAddress(Server);
            options.CaCertificateFile = Stand.CaCertificateFile;
            options.CertificateRevocationMode = X509RevocationMode.NoCheck;
            options.TokenFile = TokenFile;
            options.Namespace = @namespace;
            options.Keys.Add(new VaultTransitKeyOptions { KeyId = TransitRole.KeyId, TransitKeyName = TransitServerResource.KeyName });
        }
    }
}
