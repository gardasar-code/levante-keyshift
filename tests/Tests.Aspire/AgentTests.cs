using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>The token comes from a real Agent that logs in via AppRole and replaces the token when it expires.</summary>
public sealed class AgentTests(StandFixture stand)
{
    private static readonly byte[] Plaintext = [1, 2, 3];

    /// <summary>Margin for the Agent login and several token expirations.</summary>
    private static readonly TimeSpan WaitLimit = TransitServerResource.AgentTokenTtl * 4;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [Trait("Acceptance", "T09")]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Write_And_Read_When_Token_Is_Written_By_Agent(string server)
    {
        await WaitForTokenAsync(server, static _ => true);
        await using var host = new KeyshiftHost(("kms", x => Configure(server, x)));

        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Theory]
    [Trait("Acceptance", "T09")]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Keep_Reading_When_Agent_Replaces_Expired_Token(string server)
    {
        var first = await WaitForTokenAsync(server, static _ => true);

        // Scheduled rereading is disabled: the SDK can learn about the new token only after the server rejects the old one.
        await using var host = new KeyshiftHost(("kms", x =>
        {
            Configure(server, x);
            x.TokenRefreshInterval = TimeSpan.FromHours(1);
        }
        ));
        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        using var admin = await stand.CreateAdminAsync(server, Ct);
        await WaitUntilAsync(async () => !await admin.IsTokenValidAsync(first, Ct));
        await WaitForTokenAsync(server, x => x != first);

        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    private void Configure(string server, VaultTransitOptions options)
    {
        options.Address = stand.GetAddress(server);
        options.CaCertificateFile = stand.CaCertificateFile;
        options.CertificateRevocationMode = X509RevocationMode.NoCheck;
        options.TokenFile = stand.GetAgentTokenFile(server);
        options.Keys.Add(new VaultTransitKeyOptions { KeyId = TransitRole.KeyId, TransitKeyName = TransitServerResource.KeyName });
    }

    private async Task<string> WaitForTokenAsync(string server, Func<string, bool> accept)
    {
        var file = stand.GetAgentTokenFile(server);
        string? token = null;
        await WaitUntilAsync(async () =>
        {
            token = File.Exists(file) ? (await File.ReadAllTextAsync(file, Ct)).Trim() : null;
            return token is { Length: > 0 } && accept(token);
        });
        return token!;
    }

    private static async Task WaitUntilAsync(Func<Task<bool>> condition)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(WaitLimit);
        while (!await condition())
        {
            await Task.Delay(TimeSpan.FromMilliseconds(250), timeout.Token);
        }
    }
}
