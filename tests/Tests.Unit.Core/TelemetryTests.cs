using System.Collections.Concurrent;
using System.Diagnostics;
using System.Diagnostics.Metrics;
using Levante.Keyshift.Testing;
using Levante.Keyshift.Tests.Shared;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Testing;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class TelemetryTests
{
    private static readonly Guid MarkerTenant = Guid.Parse("deadbeef-dead-beef-dead-beefdeadbeef");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Record_Operation_Route_And_Outcome_When_Reading_By_Old_Route()
    {
        var factory = CreateFactory();
        using var keyshift = new TestKeyshift(
            static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-b", "kms-a")),
            x => x.AddSingleton(factory));
        using var writer = new TestKeyshift();
        using var durations = new MetricCollector<double>(factory, KeyshiftDiagnostics.MeterName, "keyshift.operation.duration");

        await keyshift.Encryptor.EncryptAsync(new byte[1], TestKeyshift.Context, Ct);
        await Assert.ThrowsAnyAsync<KeyshiftException>(async () => await keyshift.Encryptor.DecryptAsync(
            await writer.Encryptor.EncryptAsync(new byte[1], TestKeyshift.Context, Ct), TestKeyshift.Context, Ct));

        Assert.Collection(
            durations.GetMeasurementSnapshot(),
            static x => Assert.Equal(("encrypt", "success", "kms-b", "write"), Tags(x)),
            static x => Assert.Equal(("decrypt", "provider_rejected", "kms-a", "read"), Tags(x)));
    }

    [Fact]
    public async Task Should_Count_Each_Record_When_Batch_Has_Failures()
    {
        var factory = CreateFactory();
        using var keyshift = new TestKeyshift(
            static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-b", "kms-a")),
            x => x.AddSingleton(factory));
        using var writer = new TestKeyshift(static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-a")));
        using var durations = new MetricCollector<double>(factory, KeyshiftDiagnostics.MeterName, "keyshift.operation.duration");
        using var records = new MetricCollector<long>(factory, KeyshiftDiagnostics.MeterName, "keyshift.batch.records");
        var foreign = await writer.Encryptor.EncryptAsync(new byte[1], TestKeyshift.Context, Ct);

        using (await keyshift.Encryptor.DecryptBatchAsync(
            [new EnvelopeBatchItem(new byte[1], TestKeyshift.Context), new EnvelopeBatchItem(foreign, TestKeyshift.Context)], Ct))
        {
        }

        await keyshift.Encryptor.EncryptBatchAsync(
            [new EncryptBatchItem(new byte[1], TestKeyshift.Context), new EncryptBatchItem(new byte[1], EncryptionContext.Create(TestKeyshift.Tenant, "unknown", "x"))], Ct);

        // One batch may use several providers, so its duration has no provider and route.
        Assert.Equal(
            ["operation=decrypt_batch outcome=failed_records", "operation=encrypt_batch outcome=failed_records"],
            durations.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
        Assert.Equal(
            [
                "operation=decrypt_batch outcome=invalid_envelope",
                "operation=decrypt_batch outcome=provider_rejected provider.id=kms-a route=read",
                "operation=encrypt_batch outcome=success provider.id=kms-b route=write",
                "operation=encrypt_batch outcome=policy_violation",
            ],
            records.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
    }

    [Fact]
    public async Task Should_Record_Canceled_Batches_Without_Records_When_Caller_Cancels()
    {
        var factory = CreateFactory();
        using var keyshift = new TestKeyshift(
            static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-a")), x => x.AddSingleton(factory));
        using var durations = new MetricCollector<double>(factory, KeyshiftDiagnostics.MeterName, "keyshift.operation.duration");
        using var records = new MetricCollector<long>(factory, KeyshiftDiagnostics.MeterName, "keyshift.batch.records");
        var canceled = new CancellationToken(canceled: true);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => keyshift.Encryptor.EncryptBatchAsync(
            [new EncryptBatchItem(new byte[1], TestKeyshift.Context)], canceled));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => keyshift.Encryptor.DecryptBatchAsync(
            [new EnvelopeBatchItem(new byte[1], TestKeyshift.Context)], canceled));

        Assert.Equal(
            ["operation=encrypt_batch outcome=canceled", "operation=decrypt_batch outcome=canceled"],
            durations.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
        Assert.Empty(records.GetMeasurementSnapshot());
    }

    [Fact]
    public async Task Should_Record_Migrations_And_Failures_When_Kms_Works_And_When_It_Does_Not()
    {
        var factory = CreateFactory();
        using var writer = new TestKeyshift();
        var original = await writer.Encryptor.EncryptAsync(new byte[1], TestKeyshift.Context, Ct);
        var kmsA = new RecordingProvider(writer.InnerA);
        var kmsB = new RecordingProvider(new KeyWrapPaddedProvider("kms-b").AddKey(TestKeyshift.Key));
        using var services = TestKeyshift.CreateServices(
            [kmsA, kmsB],
            x => x.AddKeyshift(static options => options.Policies.Add(TestKeyshift.CreatePolicy("kms-b", "kms-a"))).AddSingleton(factory));
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();
        var migrator = services.GetRequiredService<IEnvelopeMigrator>();
        using var migrations = new MetricCollector<long>(factory, KeyshiftDiagnostics.MeterName, "keyshift.migrations");
        using var durations = new MetricCollector<double>(factory, KeyshiftDiagnostics.MeterName, "keyshift.operation.duration");
        using var records = new MetricCollector<long>(factory, KeyshiftDiagnostics.MeterName, "keyshift.batch.records");

        // The listener is global, so spans of parallel tests are filtered out by the trace.
        using var root = new Activity("test").Start();
        var spans = new ConcurrentQueue<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = static x => x.Name == KeyshiftDiagnostics.ActivitySourceName,
            Sample = static (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = x =>
            {
                if (x.TraceId == root.TraceId)
                {
                    spans.Enqueue(x);
                }
            },
        };
        ActivitySource.AddActivityListener(listener);

        var moved = await migrator.MigrateAsync(original, TestKeyshift.Context, Ct);
        await migrator.MigrateBatchAsync(
            [new EnvelopeBatchItem(original, TestKeyshift.Context), new EnvelopeBatchItem(moved.Envelope, TestKeyshift.Context)], Ct);
        kmsA.Before = kmsB.Before = static _ => throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "disabled.");
        await Assert.ThrowsAsync<KeyProviderException>(() => migrator.MigrateAsync(original, TestKeyshift.Context, Ct));
        await Assert.ThrowsAsync<KeyProviderException>(() => encryptor.EncryptAsync(new byte[1], TestKeyshift.Context, Ct));

        string[] operations =
        [
            "operation=migrate outcome=success provider.id=kms-a route=read",
            "operation=migrate_batch outcome=success",
            "operation=migrate outcome=provider_unavailable provider.id=kms-a route=read",
            "operation=encrypt outcome=provider_unavailable provider.id=kms-b route=write",
        ];
        Assert.Equal(operations, durations.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
        Assert.Equal(
            ["action=rewrapped", "action=rewrapped", "action=unchanged"],
            migrations.GetMeasurementSnapshot().Select(static x => Format(x.Tags)).Order(StringComparer.Ordinal));
        Assert.Equal(
            [
                "operation=migrate_batch outcome=success provider.id=kms-a route=read",
                "operation=migrate_batch outcome=success provider.id=kms-b route=write",
            ],
            records.GetMeasurementSnapshot().Select(static x => Format(x.Tags)));
        Assert.Equal(operations, spans.Select(static x => Format(x.TagObjects).Replace("keyshift.", "", StringComparison.Ordinal)));
        Assert.Equal(
            ["keyshift.migrate", "keyshift.migrate_batch", "keyshift.migrate", "keyshift.encrypt"], spans.Select(static x => x.OperationName));
        Assert.Equal(
            [ActivityStatusCode.Unset, ActivityStatusCode.Unset, ActivityStatusCode.Error, ActivityStatusCode.Error],
            spans.Select(static x => x.Status));
    }

    [Fact]
    [Trait("Acceptance", "T15")]
    public async Task Should_Not_Name_Key_Or_Context_When_Operation_Is_Refused()
    {
        using var foreign = new TestKeyshift(static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-b")));
        using var silent = CreateWithUnwrap(static _ => { });
        using var failing = CreateWithUnwrap(static _ => throw new InvalidOperationException($"{TestKeyshift.Key} {TestKeyshift.Purpose}"));
        var encryptor = silent.GetRequiredService<IEnvelopeEncryptor>();
        var context = TestKeyshift.Context;
        var envelope = await encryptor.EncryptAsync(new byte[1], context, Ct);
        var foreignEnvelope = await foreign.Encryptor.EncryptAsync(new byte[1], context, Ct);

        KeyshiftException[] errors =
        [
            await Assert.ThrowsAsync<KeyshiftPolicyException>(() => encryptor.DecryptAsync(foreignEnvelope, context, Ct)),
            await Assert.ThrowsAsync<KeyshiftPolicyException>(() => encryptor.EncryptAsync(new byte[101], context, Ct)),
            await Assert.ThrowsAsync<KeyProviderException>(() => encryptor.DecryptAsync(envelope, context, Ct)),
            await Assert.ThrowsAsync<KeyProviderException>(
                () => failing.GetRequiredService<IEnvelopeEncryptor>().DecryptAsync(envelope, context, Ct)),
        ];

        Assert.All(errors, x => Assert.All(
            new[] { TestKeyshift.Key, context.Purpose, context.ResourceId, $"{context.TenantId:D}", $"{context.TenantId:N}" },
            marker => Assert.DoesNotContain(marker, x.Message, StringComparison.OrdinalIgnoreCase)));

        static ServiceProvider CreateWithUnwrap(Action<SecretKey> unwrap)
        {
            var policy = TestKeyshift.CreatePolicy("kms-a");
            policy.MaxPlaintextSize = 100;
            var provider = new UnwrapOverrideProvider(new InMemoryKeyWrappingProvider("kms-a").AddKey(TestKeyshift.Key), unwrap);
            return TestKeyshift.CreateServices([provider], x => x.AddKeyshift(options => options.Policies.Add(policy)));
        }
    }

    [Fact]
    [Trait("Acceptance", "T15")]
    public async Task Should_Not_Leak_Markers_When_Operations_Succeed_Or_Fail()
    {
        var captured = new List<string>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = static x => x.Name == KeyshiftDiagnostics.ActivitySourceName,
            Sample = static (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = x =>
            {
                lock (captured)
                {
                    captured.Add($"{x.DisplayName} {x.StatusDescription} {string.Join(' ', x.TagObjects)}");
                }
            },
        };
        ActivitySource.AddActivityListener(listener);
        var factory = CreateFactory();
        using var durations = new MetricCollector<double>(factory, KeyshiftDiagnostics.MeterName, "keyshift.operation.duration");
        using var keyshift = new TestKeyshift(
            static x =>
            {
                TestKeyshift.WriteToA(x);
                x.Policies[0].Purpose = "marker-purpose";
            },
            x => x.AddSingleton(factory).AddFakeLogging());
        var context = EncryptionContext.Create(MarkerTenant, "marker-purpose", "marker-resource");
        var plaintext = "marker-plaintext"u8.ToArray();

        var envelope = await keyshift.Encryptor.EncryptAsync(plaintext, context, Ct);
        await keyshift.Migrator.MigrateAsync(envelope, context, Ct);
        envelope[^1] ^= 1;
        Exception?[] errors =
        [
            await Record.ExceptionAsync(() => keyshift.Encryptor.DecryptAsync(envelope, context, Ct)),
            await Record.ExceptionAsync(() => keyshift.Encryptor.DecryptAsync(plaintext, context, Ct)),
            await Record.ExceptionAsync(() => keyshift.Encryptor.EncryptAsync(
                plaintext, EncryptionContext.Create(MarkerTenant, "marker-other", "marker-resource"), Ct)),
        ];

        Assert.All(errors, static x => Assert.IsType<KeyshiftException>(x, exactMatch: false));

        // The listener is global: spans of parallel tests also arrive during the check, so a copy is taken.
        List<string> observed;
        lock (captured)
        {
            observed = [.. captured];
        }

        observed.AddRange(errors.Select(static x => x!.ToString()));
        observed.AddRange(durations.GetMeasurementSnapshot().Select(static x => string.Join(' ', x.Tags)));
        Assert.True(observed.Count >= 13, $"Captured {observed.Count} records.");
        Assert.All(observed, static x =>
        {
            Assert.DoesNotContain("marker", x, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("deadbeef", x, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(TestKeyshift.Key, x, StringComparison.OrdinalIgnoreCase);
        });
    }

    private static IMeterFactory CreateFactory() =>
        new ServiceCollection().AddMetrics().BuildServiceProvider().GetRequiredService<IMeterFactory>();

    private static string Format(IEnumerable<KeyValuePair<string, object?>> tags) =>
        string.Join(' ', tags.OrderBy(static x => x.Key, StringComparer.Ordinal).Select(static x => $"{x.Key}={x.Value}"));

    private static (object?, object?, object?, object?) Tags(CollectedMeasurement<double> x) =>
        (x.Tags["operation"], x.Tags["outcome"], x.Tags["provider.id"], x.Tags["route"]);
}
