using System.Net;
using System.Net.Http.Json;
using Levante.Keyshift.Samples.AppHost;

namespace Levante.Keyshift.Tests.Aspire;

public sealed class AccessTests(StandFixture stand)
{
    private static readonly byte[] Plaintext = [1, 2, 3];

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [Trait("Acceptance", "T09")]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Use_New_Token_When_Old_One_Is_Revoked(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(("kms", role.Configure));
        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        await role.RevokeTokenAsync(Ct);
        var denied = await Assert.ThrowsAsync<KeyProviderException>(() => host.ReadAsync(envelope, Ct));
        await role.IssueTokenAsync(Ct);

        Assert.Equal(KeyshiftErrorCode.KeyUnavailable, denied.Code);
        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }

    [Theory]
    [Trait("Acceptance", "T16")]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Deny_Administration_When_Application_Token_Is_Used(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        using var http = new HttpClient { BaseAddress = stand.GetAddress(server, TransitServerResource.EndpointName) };
        http.DefaultRequestHeaders.Add("X-Vault-Token", await File.ReadAllTextAsync(role.TokenFile, Ct));
        (HttpMethod Method, string Path)[] operations =
        [
            (HttpMethod.Get, $"transit/keys/{role.KeyName}"),
            (HttpMethod.Post, $"transit/keys/{role.KeyName}/rotate"),
            (HttpMethod.Post, $"transit/keys/{role.KeyName}/config"),
            (HttpMethod.Delete, $"transit/keys/{role.KeyName}"),
            (HttpMethod.Get, $"transit/export/encryption-key/{role.KeyName}"),
            (HttpMethod.Get, $"transit/backup/{role.KeyName}"),
            (HttpMethod.Post, $"transit/rewrap/{role.KeyName}"),
            (HttpMethod.Post, "transit/encrypt/another-key"),
            (HttpMethod.Get, "sys/mounts"),
        ];

        foreach (var (method, path) in operations)
        {
            using var request = new HttpRequestMessage(method, new Uri($"v1/{path}", UriKind.Relative));
            request.Content = method == HttpMethod.Post ? JsonContent.Create(new { }) : null;
            using var response = await http.SendAsync(request, Ct);
            Assert.True(response.StatusCode == HttpStatusCode.Forbidden, $"{method} {path}: {response.StatusCode}");
        }
    }

    [Theory]
    [Trait("Acceptance", "T16")]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Only_Read_When_Encrypt_Permission_Is_Removed(string server)
    {
        using var role = await TransitRole.CreateAsync(stand, server, Ct);
        await using var host = new KeyshiftHost(("kms", role.Configure));
        var envelope = await host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct);

        await role.SetOperationsAsync(Ct, "decrypt");
        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => host.Encryptor.EncryptAsync(Plaintext, KeyshiftHost.Context, Ct));

        Assert.Equal((KeyshiftErrorCode.KeyUnavailable, false), (error.Code, error.IsTransient));
        Assert.Equal(Plaintext, await host.ReadAsync(envelope, Ct));
    }
}
