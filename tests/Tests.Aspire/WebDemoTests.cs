using System.Net;
using System.Net.Http.Json;
using System.Text.Json.Nodes;
using Levante.Keyshift.Samples.WebDemo;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>The web demo with real servers and PostgreSQL. Every test has its own application, keys and database.</summary>
public sealed class WebDemoTests(StandFixture stand)
{
    private const string Original = "old@example.invalid";
    private const string Updated = "new@example.invalid";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Move_Records_And_Keep_Them_Readable_When_Write_Route_Is_Switched()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct, ("Migration:BatchSize", "2"));
        var ids = new List<Guid>();
        for (var i = 0; i < 5; i++)
        {
            ids.Add(await CreateAsync(host.TenantA, $"{i}@example.invalid"));
        }

        host.SwitchWriteRoute("openbao-b");
        var first = await host.RunPassAsync(Ct);
        var second = await host.RunPassAsync(Ct);

        Assert.Equal((5, 5, 0, 0), Counters(first));
        Assert.Equal((5, 0, 0, 0), Counters(second));
        Assert.Equal([2, 2, 1, 2, 2, 1], host.Migrator.Batches);

        // The records no longer need the old KMS.
        await host.Vault.SetOperationsAsync(Ct, "encrypt");
        for (var i = 0; i < ids.Count; i++)
        {
            Assert.Equal($"{i}@example.invalid", await ReadAsync(host.TenantA, ids[i]));
        }
    }

    /// <summary>The client writes after the KMS has answered and before the job saves the result.</summary>
    [Fact]
    public async Task Should_Keep_Update_When_Client_Writes_During_Migration()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        var id = await CreateAsync(host.TenantA, Original);
        var other = await CreateAsync(host.TenantB, Original);
        host.SwitchWriteRoute("openbao-b");
        host.Migrator.AfterBatch = async results =>
        {
            host.Migrator.AfterBatch = Task.FromResult;
            using var response = await PutAsync(host.TenantA, id, Updated);
            Assert.Equal(HttpStatusCode.NoContent, response.StatusCode);
            return results;
        };

        var pass = await host.RunPassAsync(Ct);

        Assert.Equal((2, 1, 1, 0), Counters(pass));
        Assert.Equal([2, 1], host.Migrator.Batches);
        Assert.Equal(Updated, await ReadAsync(host.TenantA, id));
        Assert.Equal(Original, await ReadAsync(host.TenantB, other));
        Assert.Equal((2, 0, 0, 0), Counters(await host.RunPassAsync(Ct)));
    }

    [Fact]
    public async Task Should_Move_Other_Records_When_One_Is_Damaged()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        var damaged = await CreateAsync(host.TenantA, Original);
        var id = await CreateAsync(host.TenantA, Original);
        await host.DamageAsync(damaged, Ct);
        var before = await host.ReadEnvelopeAsync(damaged, Ct);
        host.SwitchWriteRoute("openbao-b");

        var pass = await host.RunPassAsync(Ct);

        Assert.Equal((2, 1, 0, 1), Counters(pass));
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
        Assert.Equal(before, await host.ReadEnvelopeAsync(damaged, Ct));
    }

    [Fact]
    public async Task Should_Repeat_Page_When_Kms_Is_Temporarily_Unavailable()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct, ("Migration:RetryDelay", "00:00:00.010"));
        var id = await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        host.Migrator.AfterBatch = results =>
        {
            host.Migrator.AfterBatch = Task.FromResult;
            var error = new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "Test outage.", isTransient: true);
            return Task.FromResult<IReadOnlyList<MigrateItemResult>>([.. results.Select(_ => new MigrateItemResult(error))]);
        };

        var pass = await host.RunPassAsync(Ct);

        Assert.Equal((1, 1, 0, 0), Counters(pass));
        Assert.Equal([1, 1], host.Migrator.Batches);
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
    }

    [Fact]
    public async Task Should_Move_Record_In_Background_When_Write_Route_Is_Switched()
    {
        await using var host = await WebDemoHost.StartAsync(
            stand, Ct, ("Migration:Enabled", "true"), ("Migration:IdleDelay", "00:00:00.050"));
        var id = await CreateAsync(host.TenantA, Original);
        var before = await host.ReadEnvelopeAsync(id, Ct);

        host.SwitchWriteRoute("openbao-b");

        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        timeout.CancelAfter(TimeSpan.FromMinutes(1));
        while ((await host.ReadEnvelopeAsync(id, timeout.Token)).SequenceEqual(before))
        {
            await Task.Delay(TimeSpan.FromMilliseconds(50), timeout.Token);
        }

        await host.Vault.SetOperationsAsync(Ct, "encrypt");
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
    }

    [Fact]
    public async Task Should_Not_Tell_Reason_When_Operation_Fails()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        var damaged = await CreateAsync(host.TenantA, Original);
        var forbidden = await CreateAsync(host.TenantA, Original);
        await host.DamageAsync(damaged, Ct);

        var authenticationFailed = await ReadProblemAsync(host.TenantA, damaged);
        await host.Vault.SetOperationsAsync(Ct, "encrypt");
        var keyUnavailable = await ReadProblemAsync(host.TenantA, forbidden);

        Assert.Equal(HttpStatusCode.InternalServerError, authenticationFailed.Status);
        Assert.Equal(authenticationFailed, keyUnavailable);
        Assert.DoesNotContain("LKS", keyUnavailable.Body, StringComparison.Ordinal);
        Assert.DoesNotContain("Keyshift", keyUnavailable.Body, StringComparison.OrdinalIgnoreCase);

        // The operator does see it.
        var log = host.Log.GetSnapshot().Select(static x => x.Message).ToList();
        Assert.Contains($"GET of profile {damaged} failed: AuthenticationFailed.", log);
        Assert.Contains($"GET of profile {forbidden} failed: KeyUnavailable.", log);
    }

    /// <summary>Nothing listens on the port of the discard protocol, so the connection is refused.</summary>
    [Fact]
    public async Task Should_Ask_To_Retry_When_Kms_Does_Not_Answer()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct, ("Providers:vault-a:Address", "https://localhost:9"));

        using var response = await host.TenantA.PostAsJsonAsync("/profiles", new { email = Original }, Ct);

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter);
        Assert.DoesNotContain("LKS", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);
        Assert.Equal((HttpStatusCode.ServiceUnavailable, "Unhealthy"), await GetHealthAsync(host, "ready"));
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await GetHealthAsync(host, "live"));
    }

    [Fact]
    public async Task Should_Become_Unready_But_Stay_Live_When_Token_Loses_Permission()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await GetHealthAsync(host, "ready"));

        await host.Vault.SetOperationsAsync(Ct, "encrypt");

        Assert.Equal((HttpStatusCode.ServiceUnavailable, "Unhealthy"), await GetHealthAsync(host, "ready"));
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await GetHealthAsync(host, "live"));

        await host.Vault.SetOperationsAsync(Ct, "encrypt", "decrypt");
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await GetHealthAsync(host, "ready"));
    }

    /// <summary>A second purpose, whose write route is the one that the data only reads.</summary>
    [Fact]
    public async Task Should_Become_Unready_When_Checked_Read_Route_Is_Lost()
    {
        await using var host = await WebDemoHost.StartAsync(
            stand,
            Ct,
            ("KmsHealth:Purposes:1", "health.read"),
            ("Keyshift:Policies:2:Purpose", "health.read"),
            ("Keyshift:Policies:2:Write:ProviderId", "openbao-b"),
            ("Keyshift:Policies:2:Write:KeyId", "profile-key"));
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await GetHealthAsync(host, "ready"));

        await host.OpenBao.SetOperationsAsync(Ct, "encrypt");

        Assert.Equal((HttpStatusCode.ServiceUnavailable, "Unhealthy"), await GetHealthAsync(host, "ready"));
    }

    private static (int Read, int Moved, int Conflicts, int Failed) Counters(MigrationPass pass) =>
        (pass.Read, pass.Moved, pass.Conflicts, pass.Failed);

    private static async Task<Guid> CreateAsync(HttpClient client, string email)
    {
        using var response = await client.PostAsJsonAsync("/profiles", new { email }, Ct);
        Assert.Equal(HttpStatusCode.Created, response.StatusCode);
        return (await response.Content.ReadFromJsonAsync<ProfileResponse>(Ct))!.Id;
    }

    private static async Task<string> ReadAsync(HttpClient client, Guid id) =>
        (await client.GetFromJsonAsync<ProfileResponse>($"/profiles/{id}", Ct))!.Email;

    private static Task<HttpResponseMessage> PutAsync(HttpClient client, Guid id, string email) =>
        client.PutAsJsonAsync($"/profiles/{id}", new { email }, Ct);

    /// <summary>Response without the trace id, the only part that may differ.</summary>
    private static async Task<(HttpStatusCode Status, string Body)> ReadProblemAsync(HttpClient client, Guid id)
    {
        using var response = await client.GetAsync($"/profiles/{id}", Ct);
        var body = (await response.Content.ReadFromJsonAsync<JsonObject>(Ct))!;
        Assert.True(body.Remove("traceId"));
        return (response.StatusCode, body.ToJsonString());
    }

    private static async Task<(HttpStatusCode Status, string Body)> GetHealthAsync(WebDemoHost host, string name)
    {
        using var response = await host.Anonymous.GetAsync($"/health/{name}", Ct);
        return (response.StatusCode, await response.Content.ReadAsStringAsync(Ct));
    }
}
