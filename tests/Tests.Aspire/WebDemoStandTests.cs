using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using Aspire.Hosting.Testing;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Samples.WebDemo;
using Npgsql;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>The web demo as the stand starts it: a separate process with the tokens and the database of the sample.</summary>
public sealed class WebDemoStandTests(StandFixture stand) : IAsyncLifetime
{
    private const string Email = "user@example.invalid";

    private HttpClient _tenantA = null!;
    private HttpClient _tenantB = null!;
    private HttpClient _anonymous = null!;

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(2));

        // Healthy here is the answer of /health/ready.
        await stand.App.ResourceNotifications.WaitForResourceHealthyAsync("web", timeout.Token);
        _tenantA = await CreateClientAsync("tenant-a");
        _tenantB = await CreateClientAsync("tenant-b");
        _anonymous = stand.App.CreateHttpClient("web");
    }

    public ValueTask DisposeAsync()
    {
        _tenantA?.Dispose();
        _tenantB?.Dispose();
        _anonymous?.Dispose();
        return ValueTask.CompletedTask;
    }

    [Fact]
    public async Task Should_Read_Written_Value_When_Profile_Is_Created_And_Updated()
    {
        var id = await CreateAsync();
        using var read = await _tenantA.GetAsync($"/profiles/{id}", Ct);
        Assert.True(read.Headers.CacheControl?.NoStore);
        Assert.Equal(Email, (await _tenantA.GetFromJsonAsync<ProfileResponse>($"/profiles/{id}", Ct))!.Email);

        using var updated = await _tenantA.PutAsJsonAsync($"/profiles/{id}", new { email = "new@example.invalid" }, Ct);

        Assert.Equal(HttpStatusCode.NoContent, updated.StatusCode);
        Assert.Equal("new@example.invalid", (await _tenantA.GetFromJsonAsync<ProfileResponse>($"/profiles/{id}", Ct))!.Email);
    }

    [Fact]
    public async Task Should_Store_No_Plaintext_When_Profile_Is_Created()
    {
        var id = await CreateAsync();

        await using var database = await OpenDatabaseAsync();
        await using var command = database.CreateCommand("SELECT email_envelope, profiles::text FROM profiles WHERE id = $1");
        command.Parameters.Add(new() { Value = id });
        await using var reader = await command.ExecuteReaderAsync(Ct);
        Assert.True(await reader.ReadAsync(Ct));

        Assert.Equal(-1, reader.GetFieldValue<byte[]>(0).AsSpan().IndexOf("user"u8));
        Assert.DoesNotContain("user", reader.GetString(1), StringComparison.Ordinal);
    }

    /// <summary>Even a request that names the real tenant of the owner everywhere gets nothing.</summary>
    [Fact]
    public async Task Should_Answer_As_If_Profile_Is_Missing_When_Tenant_Is_Another()
    {
        var id = await CreateAsync();

        await using var database = await OpenDatabaseAsync();
        await using var command = database.CreateCommand("SELECT tenant_id FROM profiles WHERE id = $1");
        command.Parameters.Add(new() { Value = id });
        var owner = (Guid)(await command.ExecuteScalarAsync(Ct))!;
        _tenantB.DefaultRequestHeaders.Add("tenant_id", owner.ToString());

        using var read = await _tenantB.GetAsync($"/profiles/{id}?tenant_id={owner}&tenantId={owner}", Ct);
        using var missing = await _tenantB.GetAsync($"/profiles/{Guid.NewGuid()}", Ct);
        using var write = await _tenantB.PutAsJsonAsync(
            $"/profiles/{id}", new { email = "other@example.invalid", tenant_id = owner, tenantId = owner }, Ct);

        Assert.Equal(HttpStatusCode.NotFound, read.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, missing.StatusCode);
        Assert.Equal(HttpStatusCode.NotFound, write.StatusCode);
        Assert.Equal(Email, (await _tenantA.GetFromJsonAsync<ProfileResponse>($"/profiles/{id}", Ct))!.Email);
    }

    [Fact]
    public async Task Should_Refuse_When_Request_Has_No_Valid_Token()
    {
        using var unknown = stand.App.CreateHttpClient("web");
        unknown.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", "unknown");

        using var first = await _anonymous.GetAsync($"/profiles/{Guid.NewGuid()}", Ct);
        using var second = await unknown.PostAsJsonAsync("/profiles", new { email = Email }, Ct);

        Assert.Equal(HttpStatusCode.Unauthorized, first.StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, second.StatusCode);
    }

    [Fact]
    public async Task Should_Refuse_When_Body_Is_Not_Valid()
    {
        using var malformed = new StringContent("{", Encoding.UTF8, "application/json");

        using var invalid = await _tenantA.PostAsJsonAsync("/profiles", new { email = "not an address" }, Ct);
        using var broken = await _tenantA.PostAsync("/profiles", malformed, Ct);
        using var large = await _tenantA.PostAsJsonAsync("/profiles", new { email = new string('a', 20_000) }, Ct);

        Assert.Equal(HttpStatusCode.BadRequest, invalid.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, broken.StatusCode);
        Assert.Equal(HttpStatusCode.RequestEntityTooLarge, large.StatusCode);
    }

    [Fact]
    public async Task Should_Be_Live_And_Ready_When_Kms_Is_Usable()
    {
        Assert.Equal("Healthy", await _anonymous.GetStringAsync("/health/live", Ct));
        Assert.Equal("Healthy", await _anonymous.GetStringAsync("/health/ready", Ct));
    }

    private async Task<NpgsqlDataSource> OpenDatabaseAsync() =>
        NpgsqlDataSource.Create((await stand.App.GetConnectionStringAsync("profiles", Ct))!);

    private async Task<Guid> CreateAsync()
    {
        using var response = await _tenantA.PostAsJsonAsync("/profiles", new { email = Email }, Ct);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<ProfileResponse>(Ct))!.Id;
    }

    private async Task<HttpClient> CreateClientAsync(string tenant)
    {
        var file = DevelopmentTokenExtensions.GetTokenFile(Path.Combine(stand.RuntimeDirectory, "web"), tenant);
        var client = stand.App.CreateHttpClient("web");
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", await File.ReadAllTextAsync(file, Ct));
        return client;
    }
}
