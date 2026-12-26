using System.Net;
using System.Net.Http.Json;
using System.Net.Sockets;
using System.Security.Claims;
using System.Text.Json.Nodes;
using Levante.Keyshift.Samples.WebDemo;
using Microsoft.AspNetCore.Builder;
using Npgsql;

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

        Assert.Equal((5, 5, 0, 0, 0), Counters(first));
        Assert.True(second.IsClean);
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

        Assert.Equal((2, 1, 1, 0, 0), Counters(pass));
        Assert.Equal([2, 1], host.Migrator.Batches);
        Assert.Equal(Updated, await ReadAsync(host.TenantA, id));
        Assert.Equal(Original, await ReadAsync(host.TenantB, other));
        Assert.True((await host.RunPassAsync(Ct)).IsClean);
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

        Assert.Equal((2, 1, 0, 1, 0), Counters(pass));
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
        Assert.Equal(before, await host.ReadEnvelopeAsync(damaged, Ct));
    }

    [Fact]
    public async Task Should_Repeat_Page_When_Kms_Is_Temporarily_Unavailable()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct, ("Migration:RetryDelay", "00:00:00.010"));
        var id = await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        FailBatches(host, count: 1);

        var pass = await host.RunPassAsync(Ct);

        Assert.Equal((1, 1, 0, 0, 0), Counters(pass));
        Assert.Equal([1, 1], host.Migrator.Batches);
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
    }

    [Fact]
    public async Task Should_Move_Record_In_Background_When_Write_Route_Is_Switched()
    {
        await using var host = await WebDemoHost.StartAsync(
            stand, Ct, ("Migration:Enabled", "true"), ("Migration:IdleDelay", "00:00:00.500"));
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

    /// <summary>The KMS of the first page stays unavailable. The second page belongs to another one.</summary>
    [Fact]
    public async Task Should_Defer_Page_And_Go_On_When_Its_Kms_Stays_Unavailable()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        await CreateAsync(host.TenantA, Original);
        await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        FailBatches(host, count: 3);
        var time = new ShorteningTimeProvider();
        using var job = host.CreateJob(time, batchSize: 1);

        var pass = await job.RunPassAsync(Ct);

        Assert.Equal((2, 1, 0, 0, 1), Counters(pass!));
        Assert.Equal([1, 1, 1, 1], host.Migrator.Batches);
        Assert.Equal([TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30)], time.Delays);
    }

    [Fact]
    public async Task Should_Pause_And_Log_Once_Per_Page_When_All_Records_Fail()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        for (var i = 0; i < 3; i++)
        {
            await CreateAsync(host.TenantA, Original);
        }

        host.SwitchWriteRoute("openbao-b");
        await host.Vault.SetOperationsAsync(Ct, "encrypt");
        var time = new ShorteningTimeProvider();
        using var job = host.CreateJob(time, batchSize: 2);

        var pass = await job.RunPassAsync(Ct);

        Assert.Equal((3, 0, 0, 3, 0), Counters(pass!));
        Assert.Equal([TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30)], time.Delays);
        Assert.Equal(1, host.CountLog("2 profiles of one page were not moved: KeyUnavailable."));
        Assert.Equal(1, host.CountLog("1 profiles of one page were not moved: KeyUnavailable."));
    }

    [Fact]
    public async Task Should_Go_On_When_Record_Is_Deleted_During_Migration()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        var deleted = await CreateAsync(host.TenantA, Original);
        var id = await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        host.Migrator.AfterBatch = async results =>
        {
            await host.DeleteAsync(deleted, Ct);
            return results;
        };

        var pass = await host.RunPassAsync(Ct);

        Assert.Equal((2, 1, 1, 0, 0), Counters(pass));
        Assert.Equal([2], host.Migrator.Batches);
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
        using var response = await host.TenantA.GetAsync($"/profiles/{deleted}", Ct);
        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Fact]
    public async Task Should_Skip_Pass_When_Another_Instance_Runs_It()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        using var other = host.CreateJob(TimeProvider.System);
        MigrationPass? during = new();
        host.Migrator.AfterBatch = async results =>
        {
            during = await other.RunPassAsync(Ct);
            return results;
        };

        await host.RunPassAsync(Ct);

        Assert.Null(during);
        Assert.NotNull(await other.RunPassAsync(Ct));
    }

    /// <summary>
    /// Every pause ends in half a second here, so a job that polls would make another batch before the route is switched.
    /// </summary>
    [Fact]
    public async Task Should_Wait_For_Policy_Change_When_Nothing_Is_Left_To_Move()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        await CreateAsync(host.TenantA, Original);
        var time = new ShorteningTimeProvider();
        using var job = host.CreateJob(time);
        await job.StartAsync(Ct);
        await host.WaitForLogAsync("Nothing to move", 1, Ct);
        Assert.Empty(time.Delays);

        host.SwitchWriteRoute("openbao-b");

        await host.WaitForLogAsync("Nothing to move", 2, Ct);
        await job.StopAsync(Ct);
        Assert.Equal([1, 1, 1], host.Migrator.Batches);
        Assert.Equal([TimeSpan.FromSeconds(30), TimeSpan.FromSeconds(30)], time.Delays);
    }

    /// <summary>The pass has read the old policy, so the job must not wait for one more change after it.</summary>
    [Fact]
    public async Task Should_Make_Another_Pass_When_Policy_Changes_During_Pass()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        await CreateAsync(host.TenantA, Original);
        host.Migrator.AfterBatch = results =>
        {
            host.Migrator.AfterBatch = Task.FromResult;
            host.SwitchWriteRoute("openbao-b");
            return Task.FromResult(results);
        };
        using var job = host.CreateJob(new ShorteningTimeProvider());

        await job.StartAsync(Ct);

        await host.WaitForLogAsync("Migration pass: 1 records read, 1 moved", 1, Ct);
        await job.StopAsync(Ct);
    }

    [Fact]
    public async Task Should_Wait_Longer_Up_To_Limit_When_Passes_Move_Nothing()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        await host.DamageAsync(await CreateAsync(host.TenantA, Original), Ct);
        await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        var time = new ShorteningTimeProvider();
        using var job = host.CreateJob(time);

        await job.StartAsync(Ct);

        await host.WaitForLogAsync("Migration pass", 8, Ct);
        await job.StopAsync(Ct);
        Assert.Equal([0.5, 1, 2, 4, 8, 15, 15], time.Delays.Take(7).Select(static x => x.TotalMinutes));
    }

    /// <summary>The other instance waits for the lock during the second pass, so it gets the lock right after it.</summary>
    [Fact]
    public async Task Should_Not_Shorten_Pause_When_Another_Instance_Has_The_Lock()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        await host.DamageAsync(await CreateAsync(host.TenantA, Original), Ct);
        await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        await using var other = await host.Database.OpenConnectionAsync(Ct);
        Task? locked = null;
        host.Migrator.AfterBatch = results =>
        {
            if (host.Migrator.Batches.Count == 2)
            {
                locked = ExecuteAsync("SELECT pg_advisory_lock($1)");
            }

            return Task.FromResult(results);
        };
        var time = new ShorteningTimeProvider();
        using var job = host.CreateJob(time);

        await job.StartAsync(Ct);
        await host.WaitForLogAsync("Migration pass", 2, Ct);
        await locked!;
        while (time.Delays.Count < 3)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(20), Ct);
        }

        await ExecuteAsync("SELECT pg_advisory_unlock($1)");
        await host.WaitForLogAsync("Migration pass", 4, Ct);
        await job.StopAsync(Ct);
        var minutes = time.Delays.Select(static x => x.TotalMinutes).ToList();
        Assert.Equal([0.5, 1, 0.5], minutes.Take(3));
        Assert.Equal([1, 2], minutes.Where(static x => x > 0.5).Take(2));

        async Task ExecuteAsync(string sql)
        {
            await using var command = new NpgsqlCommand(sql, other);
            command.Parameters.Add(new() { Value = ProfileRepository.MigrationLock });
            await command.ExecuteNonQueryAsync(Ct);
        }
    }

    [Fact]
    public async Task Should_Keep_Result_Of_Pass_When_Session_With_Lock_Breaks()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct);
        var id = await CreateAsync(host.TenantA, Original);
        host.SwitchWriteRoute("openbao-b");
        host.Migrator.AfterBatch = async results =>
        {
            await host.BreakLockSessionAsync(Ct);
            return results;
        };

        Assert.Equal((1, 1, 0, 0, 0), Counters(await host.RunPassAsync(Ct)));

        host.Migrator.AfterBatch = async _ =>
        {
            await host.BreakLockSessionAsync(Ct);
            throw new SocketException((int)SocketError.ConnectionReset);
        };
        await Assert.ThrowsAsync<SocketException>(() => host.RunPassAsync(Ct));

        host.Migrator.AfterBatch = Task.FromResult;
        Assert.True((await host.RunPassAsync(Ct)).IsClean);
        Assert.Equal(2, host.CountLog("The session with the lock of the migration job was lost."));
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
    }

    /// <summary>When PostgreSQL restarts, Npgsql may throw such an error as it is, not as a database exception.</summary>
    [Fact]
    public async Task Should_Go_On_When_Pass_Fails_With_Socket_Error()
    {
        await using var host = await WebDemoHost.StartAsync(
            stand,
            Ct,
            ("Migration:Enabled", "true"),
            ("Migration:IdleDelay", "00:00:00.500"),
            ("Migration:RetryDelay", "00:00:00.100"));
        await host.WaitForLogAsync("Nothing to move", 1, Ct);
        var id = await CreateAsync(host.TenantA, Original);
        host.Migrator.AfterBatch = _ =>
        {
            host.Migrator.AfterBatch = Task.FromResult;
            throw new SocketException((int)SocketError.ConnectionReset);
        };

        host.SwitchWriteRoute("openbao-b");

        await host.WaitForLogAsync("Nothing to move", 2, Ct);
        Assert.Equal(1, host.CountLog("The migration pass was interrupted."));
        Assert.Equal((HttpStatusCode.OK, "Healthy"), await GetHealthAsync(host, "live"));
        await host.Vault.SetOperationsAsync(Ct, "encrypt");
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
    }

    [Fact]
    public async Task Should_Recover_When_Database_Was_Unavailable()
    {
        await using var host = await WebDemoHost.StartAsync(
            stand,
            Ct,
            ("Migration:Enabled", "true"),
            ("Migration:IdleDelay", "00:00:00.500"),
            ("Migration:RetryDelay", "00:00:00.100"));
        await host.WaitForLogAsync("Nothing to move", 1, Ct);
        var id = await CreateAsync(host.TenantA, Original);
        await host.SetDatabaseAvailableAsync(stand.Database, isAvailable: false, Ct);
        host.SwitchWriteRoute("openbao-b");
        await host.WaitForLogAsync("The migration pass was interrupted.", 2, Ct);

        using var response = await host.TenantA.GetAsync($"/profiles/{id}", Ct);
        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.DoesNotContain("Npgsql", await response.Content.ReadAsStringAsync(Ct), StringComparison.Ordinal);

        await host.SetDatabaseAvailableAsync(stand.Database, isAvailable: true, Ct);
        await host.WaitForLogAsync("Nothing to move", 2, Ct);
        await host.Vault.SetOperationsAsync(Ct, "encrypt");
        Assert.Equal(Original, await ReadAsync(host.TenantA, id));
    }

    /// <summary>The KMS is down here, so only an answer that does not need it can be 404.</summary>
    [Fact]
    public async Task Should_Not_Call_Kms_When_Updated_Profile_Is_Missing()
    {
        await using var host = await WebDemoHost.StartAsync(stand, Ct, ("Providers:vault-a:Address", "https://localhost:9"));

        using var response = await PutAsync(host.TenantA, Guid.NewGuid(), Updated);

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
    }

    [Theory]
    [InlineData("Production")]
    [InlineData("Staging")]
    public void Should_Refuse_To_Start_When_Environment_Is_Not_Development(string environment)
    {
        var builder = WebApplication.CreateBuilder(new WebApplicationOptions
        {
            EnvironmentName = environment,
            ContentRootPath = AppContext.BaseDirectory,
        });
        builder.Configuration["ConnectionStrings:profiles"] = "Host=localhost";

        var error = Assert.Throws<InvalidOperationException>(builder.AddWebDemo);

        Assert.Contains("development tokens", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Find_Tenant_Only_When_There_Is_Exactly_One_Valid_Claim()
    {
        var id = Guid.NewGuid();

        Assert.Equal(id, Find(id.ToString()));
        Assert.Null(Find());
        Assert.Null(Find("not an id"));
        Assert.Null(Find(Guid.Empty.ToString()));
        Assert.Null(Find(id.ToString(), id.ToString()));

        static Guid? Find(params string[] values) => TenantClaim.Find(
            new ClaimsPrincipal(new ClaimsIdentity(values.Select(static x => new Claim(TenantClaim.Name, x)), "Test")));
    }

    /// <summary>The next batches end with a temporary failure of every record.</summary>
    private static void FailBatches(WebDemoHost host, int count) => host.Migrator.AfterBatch = results =>
    {
        if (count-- <= 0)
        {
            return Task.FromResult(results);
        }

        var error = new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "Test outage.", isTransient: true);
        return Task.FromResult<IReadOnlyList<MigrateItemResult>>([.. results.Select(_ => new MigrateItemResult(error))]);
    };

    private static (int Read, int Moved, int Conflicts, int Failed, int Deferred) Counters(MigrationPass pass) =>
        (pass.Read, pass.Moved, pass.Conflicts, pass.Failed, pass.Deferred);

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
