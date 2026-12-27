using System.Diagnostics.Metrics;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Format;
using Levante.Keyshift.Policies;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging.Testing;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Tests.Unit.Core.Policies;

[Trait("Acceptance", "T14")]
public sealed class PolicyReloadTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Use_One_Snapshot_Per_Operation_When_Policy_Changes_Under_Load()
    {
        using var host = CreateHost(out var configuration, out _);
        await host.StartAsync(Ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        var workers = Enumerable.Range(0, 4).Select(_ => Task.Run(
            async () =>
            {
                var providers = new HashSet<string>();
                while (!stop.IsCancellationRequested)
                {
                    var envelope = await encryptor.EncryptAsync("data"u8.ToArray(), TestKeyshift.Context, Ct);
                    var layout = EnvelopeReader.Read(envelope);
                    var pair = $"{Text(envelope[layout.ProviderId])}/{Text(envelope[layout.KeyId])}";
                    providers.Add(pair);
                    using var plaintext = await encryptor.DecryptAsync(envelope, TestKeyshift.Context, Ct);
                }

                return providers;
            },
            Ct)).ToArray();

        for (var i = 0; i < 100; i++)
        {
            Switch(configuration, i % 2 == 0 ? ("kms-b", "key-b") : ("kms-a", "key-a"));
            await Task.Delay(1, Ct);
        }

        await stop.CancelAsync();
        var used = (await Task.WhenAll(workers)).SelectMany(static x => x).ToHashSet();

        // A mixed snapshot would yield the combinations kms-a/key-b or kms-b/key-a.
        Assert.Subset(new HashSet<string> { "kms-a/key-a", "kms-b/key-b" }, used);
        Assert.Equal(2, used.Count);
    }

    /// <summary>The policy changes while the operation looks for its route. The result must follow the policy it started with.</summary>
    [Theory]
    [InlineData(false, EnvelopeFormat.Aes256Gcm)]
    [InlineData(false, EnvelopeFormat.ChaCha20Poly1305)]
    [InlineData(true, EnvelopeFormat.Aes256Gcm)]
    [InlineData(true, EnvelopeFormat.ChaCha20Poly1305)]
    public async Task Should_Migrate_By_One_Snapshot_When_Policy_Changes_During_Operation(bool isBatch, int algorithmId)
    {
        var a = new RouteObserver(new InMemoryKeyWrappingProvider("kms-a").AddKey("key-a"));
        var b = new RouteObserver(new KeyWrapPaddedProvider("kms-b").AddKey("key-b"));
        using var host = CreateHost(out var configuration, out _, a, b);
        await host.StartAsync(Ct);
        var envelope = await host.Services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(
            "data"u8.ToArray(), TestKeyshift.Context, Ct);
        var migrator = host.Services.GetRequiredService<IEnvelopeMigrator>();
        configuration["Policies:0:Write:AlgorithmId"] = $"{algorithmId}";
        Switch(configuration, ("kms-b", "key-b"));

        // Routes are compared by algorithm first, so with another algorithm the name of the write provider is not read.
        var observer = algorithmId == EnvelopeFormat.Aes256Gcm ? b : a;
        observer.OnNextRoute = () =>
        {
            configuration["Policies:0:Write:AlgorithmId"] = $"{EnvelopeFormat.Aes256Gcm}";
            Switch(configuration, ("kms-a", "key-a"));
        };
        var item = new EnvelopeBatchItem(envelope, TestKeyshift.Context);
        MigrationResult[] results = isBatch
            ? [.. (await migrator.MigrateBatchAsync([item, item], Ct)).Select(static x => x.Result!.Value)]
            : [await migrator.MigrateAsync(envelope, TestKeyshift.Context, Ct)];

        Assert.Null(observer.OnNextRoute);
        Assert.All(results, x =>
        {
            var layout = EnvelopeReader.Read(x.Envelope.Span);
            Assert.Equal(("kms-b", algorithmId), (Text(x.Envelope.Span[layout.ProviderId]), layout.AlgorithmId));
        });
    }

    [Fact]
    public async Task Should_Encrypt_Batch_By_One_Snapshot_When_Policy_Changes_During_Operation()
    {
        var a = new RouteObserver(new InMemoryKeyWrappingProvider("kms-a").AddKey("key-a"));
        using var host = CreateHost(out var configuration, out _, a);
        await host.StartAsync(Ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        var item = new EncryptBatchItem("data"u8.ToArray(), TestKeyshift.Context);
        a.OnNextRoute = () => Switch(configuration, ("kms-b", "key-b"));

        var results = await encryptor.EncryptBatchAsync([item, item], Ct);

        Assert.Null(a.OnNextRoute);
        Assert.All(results, static x => Assert.Equal("kms-a", ReadProvider(x.Envelope!.Value.Span)));
        Assert.Equal("kms-b", ReadProvider(await encryptor.EncryptAsync(item.Plaintext, item.Context, Ct)));

        static string ReadProvider(ReadOnlySpan<byte> envelope) => Text(envelope[EnvelopeReader.Read(envelope).ProviderId]);
    }

    [Fact]
    public async Task Should_Read_Batch_By_One_Snapshot_When_Policy_Changes_During_Operation()
    {
        var a = new RouteObserver(new InMemoryKeyWrappingProvider("kms-a").AddKey("key-a"));
        using var host = CreateHost(out var configuration, out _, a);
        await host.StartAsync(Ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        var item = new EnvelopeBatchItem(
            await encryptor.EncryptAsync("data"u8.ToArray(), TestKeyshift.Context, Ct), TestKeyshift.Context);
        a.OnNextRoute = () =>
        {
            configuration["Policies:0:Read:0:ProviderId"] = "kms-b";
            configuration["Policies:0:Read:0:KeyId"] = "key-b";
            Switch(configuration, ("kms-b", "key-b"));
        };

        using var result = await encryptor.DecryptBatchAsync([item, item], Ct);

        Assert.All(result, static x => Assert.True(x.IsSuccess));
        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => encryptor.DecryptAsync(item.Envelope, item.Context, Ct));
    }

    [Theory]
    [InlineData("Policies:0:Write:ProviderId", "marker-unknown", "LKS5214")]
    [InlineData("Policies:0:Write:KeyId", "marker-unknown", "LKS5219")]
    [InlineData("Policies:0:Read:0:KeyId", "marker-unknown", "LKS5219")]
    [InlineData("Policies:0:Tenants:Mode", "marker-unknown", "LKS5217")]
    [InlineData("Policies:0:MaxPlaintextSize", "marker-unknown", "LKS5217")]
    public async Task Should_Keep_Previous_Policy_And_Notify_Operator_When_Update_Is_Invalid(
        string key, string value, string code)
    {
        using var host = CreateHost(out var configuration, out var logs);
        await host.StartAsync(Ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        using var reloads = new MetricCollector<long>(
            host.Services.GetRequiredService<IMeterFactory>(), KeyshiftDiagnostics.MeterName, "keyshift.policy.reloads");

        configuration[key] = value;
        configuration.Reload();

        var envelope = await encryptor.EncryptAsync("data"u8.ToArray(), TestKeyshift.Context, Ct);
        Assert.Equal("kms-a", Text(envelope[EnvelopeReader.Read(envelope).ProviderId]));
        Assert.Equal("rejected", Assert.Single(reloads.GetMeasurementSnapshot()).Tags["outcome"]);
        var record = Assert.Single(logs.GetSnapshot(), static x => x.Level == LogLevel.Error);
        Assert.Contains(code, record.Message, StringComparison.Ordinal);
        Assert.DoesNotContain("marker", record.Message, StringComparison.Ordinal);

        // The fixed configuration is applied without a restart.
        configuration["Policies:0:Tenants:Mode"] = "Any";
        configuration["Policies:0:MaxPlaintextSize"] = "1000";
        configuration["Policies:0:Read:0:KeyId"] = "key-a";
        Switch(configuration, ("kms-b", "key-b"));
        envelope = await encryptor.EncryptAsync("data"u8.ToArray(), TestKeyshift.Context, Ct);
        Assert.Equal("kms-b", Text(envelope[EnvelopeReader.Read(envelope).ProviderId]));
        Assert.Equal("applied", reloads.LastMeasurement!.Tags["outcome"]);
        Assert.Contains(logs.GetSnapshot(), static x => x is { Level: LogLevel.Information, Message: "Keyshift policy reloaded." });
    }

    [Theory]
    [InlineData("Policies:0:Write:KeyId", "a/b", "LKS5215")]
    [InlineData("Policies:0:Write:KeyId", "unknown", "LKS5219")]
    [InlineData("Policies:0:Read:0:KeyId", "unknown", "LKS5219")]
    public async Task Should_Fail_On_Start_When_Initial_Configuration_Is_Invalid(string key, string value, string code)
    {
        using var host = CreateHost(out var configuration, out _);
        configuration[key] = value;

        var error = await Assert.ThrowsAsync<OptionsValidationException>(() => host.StartAsync(Ct));

        Assert.Contains(code, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task Should_Read_Old_Records_When_Update_Points_To_Unknown_Key()
    {
        using var host = CreateHost(out var configuration, out _);
        await host.StartAsync(Ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        var old = await encryptor.EncryptAsync("data"u8.ToArray(), TestKeyshift.Context, Ct);

        // The old route is no longer in Read, so an applied policy would make the record unreadable.
        configuration["Policies:0:Read:0:KeyId"] = "unknown";
        Switch(configuration, ("kms-a", "unknown"));

        using var plaintext = await encryptor.DecryptAsync(old, TestKeyshift.Context, Ct);
        Assert.Equal("data", Text(plaintext.Span));
    }

    [Fact]
    public async Task Should_Apply_Change_When_Configuration_Changes_While_Initial_Policy_Is_Loaded()
    {
        using var host = CreateHost(out var configuration, out _);
        Task? change = null;
        var source = new KeyshiftOptionsSource(configuration, _ => change ??= ChangeWhileLoading());
        using var policies = new PolicySnapshotHolder(
            source,
            host.Services.GetServices<IKeyWrappingProvider>(),
            host.Services.GetRequiredService<KeyshiftTelemetry>(),
            NullLogger<PolicySnapshotHolder>.Instance);

        await change!;

        Assert.Equal("key-b", policies.Current.ResolveWrite(TestKeyshift.Context).KeyId);

        // The values are already read, and the constructor has not finished yet.
        Task ChangeWhileLoading()
        {
            var task = Task.Run(() => Switch(configuration, ("kms-b", "key-b")), Ct);
            SpinWait.SpinUntil(() => task.IsCompleted, TimeSpan.FromMilliseconds(200));
            return task;
        }
    }

    [Fact]
    public void Should_Stop_Listening_To_Changes_When_Initial_Policy_Is_Invalid()
    {
        using var host = CreateHost(out var configuration, out _);
        configuration["Policies:0:Write:KeyId"] = "a/b";
        var loads = 0;
        var source = new KeyshiftOptionsSource(configuration, _ => loads++);

        Assert.Throws<OptionsValidationException>(() => new PolicySnapshotHolder(
            source,
            host.Services.GetServices<IKeyWrappingProvider>(),
            host.Services.GetRequiredService<KeyshiftTelemetry>(),
            NullLogger<PolicySnapshotHolder>.Instance));
        configuration.Reload();

        Assert.Equal(1, loads);
    }

    /// <summary>Otherwise the misspelled <c>Tenants</c> would leave its default in effect: every tenant.</summary>
    [Theory]
    [InlineData("Policies:0:Tenant:Mode")]
    [InlineData("Policies:0:Tenants:Allow:0")]
    [InlineData("Policies:0:Write:Algorithm")]
    [InlineData("Providers:kms-a:Modes")]
    [InlineData("Policy:0:Purpose")]
    [InlineData("Providers")]
    [InlineData("Providers:kms-b")]
    [InlineData("Policies")]
    [InlineData("Policies:0")]
    [InlineData("Policies:0:Tenants")]
    [InlineData("Policies:0:Tenants", "")]
    [InlineData("Policies:0:Tenants:Mode")]
    [InlineData("Policies:0:Tenants:Mode", "")]
    [InlineData("Policies:0:Tenants:Mode", null)]
    [InlineData("Policies:0:Tenants:Mode:0", "Any")]
    [InlineData("Policies:0:Tenants:Allowed")]
    [InlineData("Policies:0:Tenants:Allowed:0")]
    [InlineData("Policies:0:MaxPlaintextSize", "")]
    [InlineData("Policies:0:Write")]
    [InlineData("Policies:0:Write:AlgorithmId", "")]
    [InlineData("Policies:0:Read")]
    [InlineData("Policies:0:Read:2")]
    public async Task Should_Reject_Unclear_Setting_At_Startup_And_On_Reload(string name, string? value = "marker")
    {
        using var host = CreateHost(out var configuration, out var logs);
        await host.StartAsync(Ct);
        var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
        configuration[name] = value;

        Switch(configuration, ("kms-b", "key-b"));

        Assert.Equal("kms-a", EnvelopeFormat.ReadUnverifiedRoute(
            await encryptor.EncryptAsync("data"u8.ToArray(), TestKeyshift.Context, Ct)).ProviderId);
        var log = Assert.Single(logs.GetSnapshot(), static x => x.Level == LogLevel.Error);
        Assert.Contains("LKS5217", log.Message, StringComparison.Ordinal);

        var error = Assert.Throws<OptionsValidationException>(new KeyshiftOptionsSource(configuration, configure: null).Load);
        Assert.Equal(error.Message, log.Message[log.Message.IndexOf("LKS5217", StringComparison.Ordinal)..]);
        Assert.Contains(error.Failures, x => name.StartsWith(x.Split(' ')[1], StringComparison.Ordinal));
        Assert.DoesNotContain("marker", error.Message, StringComparison.Ordinal);
    }

    /// <summary>Such sections are how JSON says "nothing here".</summary>
    [Theory]
    [InlineData("Policies:0:Read", "")]
    [InlineData("Policies:0:Tenants:Allowed", "")]
    [InlineData("POLICIES:0:TENANTS:MODE", "any")]
    public void Should_Accept_Empty_List_And_Any_Case_Of_Names(string name, string value)
    {
        using var host = CreateHost(out var configuration, out _);
        configuration[name] = value;

        Assert.Equal(TenantMode.Any, new KeyshiftOptionsSource(configuration, configure: null).Load().Policies[0].Tenants.Mode);
    }

    [Theory]
    [InlineData("null", "is empty")]
    [InlineData("{}", "is empty")]
    [InlineData("[]", "must be a section")]
    [InlineData("""{ "Allowed": [] }""", "has no Mode")]
    [InlineData("""{ "Allowed": null }""", "has no Mode")]
    [InlineData("""{ "Mode": null }""", "Mode is empty")]
    public void Should_Reject_Tenants_When_Json_Does_Not_Say_Who_Is_Allowed(string tenants, string reason)
    {
        var configuration = FromJson($$"""{ "Policies": [ { "Purpose": "p", "Tenants": {{tenants}} } ] }""");

        var error = Assert.Throws<OptionsValidationException>(new KeyshiftOptionsSource(configuration, configure: null).Load);

        Assert.Contains($"Policies:0:Tenants", Assert.Single(error.Failures), StringComparison.Ordinal);
        Assert.Contains(reason, error.Message, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("null")]
    [InlineData("{}")]
    public void Should_Reject_Provider_When_Json_Does_Not_Say_Its_Mode(string provider)
    {
        var configuration = FromJson($$"""{ "Providers": { "kms-a": {{provider}} } }""");

        var error = Assert.Throws<OptionsValidationException>(new KeyshiftOptionsSource(configuration, configure: null).Load);

        Assert.Equal("LKS5217: Providers:kms-a is empty.", Assert.Single(error.Failures));
    }

    /// <summary>Otherwise a mistake that appears between the two steps would be bound as the default: every tenant.</summary>
    [Fact]
    public void Should_Bind_Checked_Settings_When_Configuration_Changes_After_Check()
    {
        var values = new Dictionary<string, string?> { ["Tenants:Mode"] = "List" };
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(values).Build();
        var copy = Settings.SettingsNode.Section(new()
        {
            ["Tenants"] = Settings.SettingsNode.Section(new() { ["Mode"] = Settings.SettingsNode.Choice<TenantMode>() }),
        }).Read(configuration, "code", out var errors);

        configuration["Tenants:Mode"] = "Any";

        Assert.Empty(errors);
        Assert.Equal("List", copy["Tenants:Mode"]);
    }

    [Fact]
    public void Should_Describe_Every_Option_When_Schema_Is_Checked()
    {
        var policy = KeyshiftOptionsSource.Schema.Members!["Policies"].Item!;

        AssertDescribed<KeyshiftOptions>(KeyshiftOptionsSource.Schema);
        AssertDescribed<ProviderModeOptions>(KeyshiftOptionsSource.Schema.Members!["Providers"].Item!);
        AssertDescribed<PolicyOptions>(policy);
        AssertDescribed<TenantOptions>(policy.Members!["Tenants"]);
        AssertDescribed<RouteOptions>(policy.Members["Write"]);
        AssertDescribed<RouteOptions>(policy.Members["Read"].Item!);
        AssertDescribed<SearchIndexOptions>(policy.Members["Indexes"].Item!);

        static void AssertDescribed<TOptions>(Settings.SettingsNode node) =>
            Assert.Equal(typeof(TOptions).GetProperties().Select(static x => x.Name).Order(), node.Members!.Keys.Order());
    }

    [Fact]
    public void Should_Reject_Second_Registration_When_Keyshift_Is_Already_Added()
    {
        var services = new ServiceCollection().AddKeyshift(TestKeyshift.WriteToA);

        Assert.Throws<InvalidOperationException>(() => services.AddKeyshift(TestKeyshift.WriteToA));
    }

    private static IConfiguration FromJson(string json) =>
        new ConfigurationBuilder().AddJsonStream(new MemoryStream(System.Text.Encoding.UTF8.GetBytes(json))).Build();

    private static IHost CreateHost(
        out IConfigurationRoot configuration, out FakeLogCollector logs, IKeyWrappingProvider? a = null, IKeyWrappingProvider? b = null)
    {
        configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Providers:kms-a:Mode"] = "ReadWrite",
            ["Policies:0:Purpose"] = TestKeyshift.Purpose,
            ["Policies:0:Tenants:Mode"] = "Any",
            ["Policies:0:MaxPlaintextSize"] = "1000",
            ["Policies:0:Write:ProviderId"] = "kms-a",
            ["Policies:0:Write:KeyId"] = "key-a",
            ["Policies:0:Read:0:ProviderId"] = "kms-a",
            ["Policies:0:Read:0:KeyId"] = "key-a",
            ["Policies:0:Read:1:ProviderId"] = "kms-b",
            ["Policies:0:Read:1:KeyId"] = "key-b",
        }).Build();
        var builder = Host.CreateEmptyApplicationBuilder(new HostApplicationBuilderSettings { EnvironmentName = "Production" });
        builder.Services.AddFakeLogging();
        builder.Services.AddMetrics();
        builder.Services.AddKeyshift(configuration);
        builder.Services.AddSingleton(a ?? new InMemoryKeyWrappingProvider("kms-a").AddKey("key-a"));
        builder.Services.AddSingleton(b ?? new KeyWrapPaddedProvider("kms-b").AddKey("key-b"));
        var host = builder.Build();
        logs = host.Services.GetFakeLogCollector();
        return host;
    }

    private static void Switch(IConfigurationRoot configuration, (string ProviderId, string KeyId) route)
    {
        configuration["Policies:0:Write:ProviderId"] = route.ProviderId;
        configuration["Policies:0:Write:KeyId"] = route.KeyId;
        configuration.Reload();
    }

    private static string Text(ReadOnlySpan<byte> value) => System.Text.Encoding.ASCII.GetString(value);

    /// <summary>Runs an action at the moment when the core reads the name of the provider to compare a route.</summary>
    private sealed class RouteObserver(IKeyWrappingProvider inner) : IKeyWrappingProvider
    {
        private Action? _onNextRoute;

        /// <summary>Runs once and is then cleared.</summary>
        public Action? OnNextRoute
        {
            get => _onNextRoute;
            set => _onNextRoute = value;
        }

        public string ProviderId
        {
            get
            {
                Interlocked.Exchange(ref _onNextRoute, null)?.Invoke();
                return inner.ProviderId;
            }
        }

        public ProviderCapabilities Capabilities => ProviderCapabilities.None;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
    }
}
