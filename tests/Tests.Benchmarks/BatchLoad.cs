using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Benchmarks;

/// <summary>
/// Batch operations of the SDK against parallel single ones, for groups of the same number of records of 4 KiB:
/// writing them, reading them and moving them to another KMS. A caller starts the next group when the whole previous one is done.
/// </summary>
internal static class BatchLoad
{
    private const string Purpose = "profile.email";
    private const string Source = "source";
    private const string Target = "target";
    private const int RecordCount = 1024;
    private const int DefaultConcurrency = 64;

    private static readonly TimeSpan Warmup = TimeSpan.FromSeconds(0.4);
    private static readonly TimeSpan Duration = TimeSpan.FromSeconds(1);

    private static readonly EncryptionContext[] Contexts =
        [.. Enumerable.Range(0, RecordCount).Select(static i => EncryptionContext.Create(Guid.NewGuid(), Purpose, $"profile-{i}"))];

    private static readonly byte[] Plaintext = RandomNumberGenerator.GetBytes(4096);

    private delegate Task RecordOperation(IServiceProvider services, int record);

    private delegate Task BatchOperation(IServiceProvider services, IReadOnlyList<int> records);

    /// <param name="source">KMS that the records are moved from.</param>
    /// <param name="target">KMS for writing and reading, and the one that the records are moved to.</param>
    /// <param name="onlyScenario"><c>write</c>, <c>read</c> or <c>migrate</c>. Without it all three run.</param>
    public static async Task RunAsync(TransitServer source, TransitServer target, string? onlyScenario)
    {
        Console.WriteLine($"{RuntimeInformation.FrameworkDescription}, {RuntimeInformation.OSDescription}");
        Console.WriteLine($"Source: {await source.DescribeAsync()}");
        Console.WriteLine($"Target: {await target.DescribeAsync()}");
        Console.WriteLine(
            "| Scenario | Records | Callers | Calls | Records/s | Group p50, ms | Requests per record | KiB per record | HTTP |");
        Console.WriteLine("|---|---:|---:|---|---:|---:|---:|---:|---|");

        var atTarget = await EncryptAsync(Target, target);
        var atSource = await EncryptAsync(Source, source);
        await RunScenarioAsync(
            "write",
            static async (services, i) =>
                await services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(Plaintext, Contexts[i]),
            static async (services, records) =>
            {
                var result = await services.GetRequiredService<IEnvelopeEncryptor>()
                    .EncryptBatchAsync([.. records.Select(static i => new EncryptBatchItem(Plaintext, Contexts[i]))]);
                Check(result.All(static x => x.IsSuccess));
            });
        await RunScenarioAsync(
            "read",
            async (services, i) =>
            {
                using var plaintext = await services.GetRequiredService<IEnvelopeEncryptor>().DecryptAsync(atTarget[i], Contexts[i]);
            },
            async (services, records) =>
            {
                using var result = await services.GetRequiredService<IEnvelopeEncryptor>()
                    .DecryptBatchAsync([.. records.Select(i => new EnvelopeBatchItem(atTarget[i], Contexts[i]))]);
                Check(result.All(static x => x.IsSuccess));
            });
        await RunScenarioAsync(
            "migrate",
            async (services, i) =>
            {
                var result = await services.GetRequiredService<IEnvelopeMigrator>().MigrateAsync(atSource[i], Contexts[i]);
                Check(result.Action == MigrationAction.Rewrapped);
            },
            async (services, records) =>
            {
                var result = await services.GetRequiredService<IEnvelopeMigrator>()
                    .MigrateBatchAsync([.. records.Select(i => new EnvelopeBatchItem(atSource[i], Contexts[i]))]);
                Check(result.All(static x => x.Result?.Action == MigrationAction.Rewrapped));
            });

        static void Check(bool isDone)
        {
            if (!isDone)
            {
                throw new InvalidOperationException("A record failed.");
            }
        }

        async Task RunScenarioAsync(string scenario, RecordOperation single, BatchOperation batch)
        {
            if (onlyScenario is not null && onlyScenario != scenario)
            {
                return;
            }

            foreach (var size in new[] { 1, 8, 32, 128 })
            {
                foreach (var callers in new[] { 1, 8 })
                {
                    await RunSingleAsync(scenario, size, callers, DefaultConcurrency, single);
                    await RunBatchAsync(scenario, size, callers, batch);
                }
            }

            // Is it the default limit that holds the single calls back?
            await RunSingleAsync(scenario, 128, 8, 4 * DefaultConcurrency, single);
        }

        async Task RunSingleAsync(string scenario, int size, int callers, int concurrency, RecordOperation operation)
        {
            await using var services = CreateTransitServices(concurrency);

            // A record has at most one call in flight, so this is also the limit of calls. The queue of the provider stays empty.
            using var slots = new SemaphoreSlim(concurrency);
            await MeasureAsync(
                scenario,
                size,
                callers,
                $"single, up to {concurrency}",
                records => Task.WhenAll(records.Select(record => LimitAsync(slots, operation, services, record))));
        }

        async Task RunBatchAsync(string scenario, int size, int callers, BatchOperation operation)
        {
            await using var services = CreateTransitServices(DefaultConcurrency);
            await MeasureAsync(scenario, size, callers, "batch", records => operation(services, records));
        }

        ServiceProvider CreateTransitServices(int concurrency)
        {
            return CreateServices(
                x => x
                    .AddKeyshiftVaultTransit(Source, options => Configure(options, source))
                    .AddKeyshiftVaultTransit(Target, options => Configure(options, target)),
                Target,
                Source);

            void Configure(VaultTransitOptions options, TransitServer server)
            {
                server.Configure(options);
                options.MaxConcurrency = concurrency;
            }
        }
    }

    private static async Task LimitAsync(SemaphoreSlim slots, RecordOperation operation, IServiceProvider services, int record)
    {
        await slots.WaitAsync();
        try
        {
            await operation(services, record);
        }
        finally
        {
            slots.Release();
        }
    }

    private static async Task<byte[][]> EncryptAsync(string providerId, TransitServer server)
    {
        await using var services = CreateServices(x => x.AddKeyshiftVaultTransit(providerId, server.Configure), providerId);
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();
        var envelopes = new byte[RecordCount][];
        await Parallel.ForAsync(0, RecordCount, async (i, ct) =>
            envelopes[i] = await encryptor.EncryptAsync(RandomNumberGenerator.GetBytes(4096), Contexts[i], ct));
        return envelopes;
    }

    private static ServiceProvider CreateServices(
        Action<IServiceCollection> addProviders, string write, params string[] read)
    {
        var services = new ServiceCollection();
        addProviders(services);
        return services
            .AddKeyshift(options =>
            {
                var policy = new PolicyOptions { Purpose = Purpose, Write = CreateRoute(write) };
                foreach (var provider in read)
                {
                    policy.Read.Add(CreateRoute(provider));
                }

                options.Policies.Add(policy);
            })
            .BuildServiceProvider();

        static RouteOptions CreateRoute(string provider) => new() { ProviderId = provider, KeyId = TransitServer.KeyId };
    }

    private static async Task MeasureAsync(string scenario, int size, int callers, string calls, Func<int[], Task> operation)
    {
        var (requests, protocol) = await CountRequestsAsync(() => RunGroupAsync(0, 0));
        await RunCallersAsync(Warmup);
        var allocatedBefore = GC.GetTotalAllocatedBytes(precise: true);
        var startedAt = Stopwatch.GetTimestamp();
        var latencies = await RunCallersAsync(Duration);
        var elapsed = Stopwatch.GetElapsedTime(startedAt);
        var allocated = GC.GetTotalAllocatedBytes(precise: true) - allocatedBefore;

        Array.Sort(latencies);
        var records = (double)latencies.Length * size;
        Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"| {scenario} | {size} | {callers} | {calls} | {records / elapsed.TotalSeconds:F0} | {latencies[latencies.Length / 2]:F2} | {(double)requests / size:0.###} | {allocated / records / 1024:F1} | {protocol} |"));

        async Task<double[]> RunCallersAsync(TimeSpan duration)
        {
            var startedAt = Stopwatch.GetTimestamp();
            var latencies = await Task.WhenAll(Enumerable.Range(0, callers).Select(caller => Task.Run(async () =>
            {
                var result = new List<double>();
                for (var group = 0; Stopwatch.GetElapsedTime(startedAt) < duration; group++)
                {
                    var groupStartedAt = Stopwatch.GetTimestamp();
                    await RunGroupAsync(caller, group);
                    result.Add(Stopwatch.GetElapsedTime(groupStartedAt).TotalMilliseconds);
                }

                return result;
            })));
            return [.. latencies.SelectMany(static x => x)];
        }

        // A failure stops the measurement.
        Task RunGroupAsync(int caller, int group)
        {
            var first = ((caller * 128) + (group * size)) % RecordCount;
            return operation([.. Enumerable.Range(first, size).Select(static i => i % RecordCount)])
                .WaitAsync(TimeSpan.FromSeconds(30));
        }
    }

    /// <summary>Counts the HTTP requests of both kinds of calls in the same way, outside the measured time.</summary>
    private static async Task<(int Requests, string Protocol)> CountRequestsAsync(Func<Task> action)
    {
        var requests = 0;
        var protocol = string.Empty;
        using var listener = new MeterListener
        {
            InstrumentPublished = static (instrument, listener) =>
            {
                if (instrument.Name == "http.client.request.duration")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<double>((_, _, tags, _) =>
        {
            Interlocked.Increment(ref requests);
            foreach (var tag in tags)
            {
                protocol = tag.Key == "network.protocol.version" ? $"{tag.Value}" : protocol;
            }
        });
        listener.Start();
        await action();
        return (requests, protocol);
    }
}
