using System.Diagnostics;
using System.Diagnostics.Metrics;
using System.Globalization;
using System.Security.Cryptography;
using Levante.Keyshift.Vault.StrictTls;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Benchmarks;

/// <summary>
/// One TLS transport of the adapter on the stand's real Transit. .NET reads the HTTP/2 switch once per process, so each
/// transport needs its own process.
/// </summary>
internal static class TlsLoad
{
    private const int NewConnections = 100;

    private static readonly TimeSpan Warmup = TimeSpan.FromSeconds(1);
    private static readonly TimeSpan Duration = TimeSpan.FromSeconds(3);
    private static readonly EncryptionContext Context = EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1");
    private static readonly byte[] Plaintext = RandomNumberGenerator.GetBytes(256);

    private static long _openConnections;
    private static bool _isObservable;

    public static async Task RunAsync(TransitServer server, VaultTlsMode mode)
    {
        using var listener = new MeterListener
        {
            InstrumentPublished = static (instrument, listener) =>
            {
                if (instrument.Name == "http.client.open_connections")
                {
                    _isObservable = instrument.IsObservable;
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        listener.SetMeasurementEventCallback<long>(static (_, value, _, _) => Interlocked.Add(ref _openConnections, value));
        listener.Start();

        Console.WriteLine($"{mode}, HTTP/2 switch: {Environment.GetEnvironmentVariable("DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_HTTP2SUPPORT") ?? "default"}");
        Console.WriteLine("| Writes | Threads | Ops/s | p50, ms | p95, ms | p99, ms | CPU, us/op | Allocated, KB/op | Connections |");
        Console.WriteLine("|---|---:|---:|---:|---:|---:|---:|---:|---:|");
        await using (var services = CreateServices(server, mode))
        {
            var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();
            foreach (var concurrency in new[] { 1, 16, 64 })
            {
                await MeasureAsync(encryptor, concurrency, Warmup);
                await PrintAsync(listener, "pooled connection", concurrency, () => MeasureAsync(encryptor, concurrency, Duration));
            }
        }

        await MeasureNewConnectionsAsync(server, mode, NewConnections / 5);
        await PrintAsync(listener, "new connection", 1, () => MeasureNewConnectionsAsync(server, mode, NewConnections));
    }

    private static ServiceProvider CreateServices(TransitServer server, VaultTlsMode mode) => new ServiceCollection()
        .AddKeyshiftVaultTransit("kms", server.Configure, mode)
        .AddKeyshift(static options => options.Policies.Add(new PolicyOptions
        {
            Purpose = "profile.email",
            Write = new RouteOptions { ProviderId = "kms", KeyId = TransitServer.KeyId },
        }))
        .BuildServiceProvider();

    private static async Task<double[]> MeasureAsync(IEnvelopeEncryptor encryptor, int concurrency, TimeSpan duration)
    {
        var startedAt = Stopwatch.GetTimestamp();
        var latencies = await Task.WhenAll(Enumerable.Range(0, concurrency).Select(_ => Task.Run(async () =>
        {
            var own = new List<double>();
            while (Stopwatch.GetElapsedTime(startedAt) < duration)
            {
                own.Add(await TimeAsync(encryptor));
            }

            return own;
        })));
        return [.. latencies.SelectMany(static x => x)];
    }

    /// <summary>A new provider for each write, so the time includes TCP, the handshake and the check of the certificate.</summary>
    private static async Task<double[]> MeasureNewConnectionsAsync(TransitServer server, VaultTlsMode mode, int count)
    {
        var latencies = new double[count];
        for (var i = 0; i < count; i++)
        {
            await using var services = CreateServices(server, mode);
            latencies[i] = await TimeAsync(services.GetRequiredService<IEnvelopeEncryptor>());
        }

        return latencies;
    }

    private static async Task<double> TimeAsync(IEnvelopeEncryptor encryptor)
    {
        var startedAt = Stopwatch.GetTimestamp();
        await encryptor.EncryptAsync(Plaintext, Context);
        return Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
    }

    /// <summary>.NET 10 reports each change of the number of connections, .NET 11 reports the number on request.</summary>
    private static long CountConnections(MeterListener listener)
    {
        if (_isObservable)
        {
            Interlocked.Exchange(ref _openConnections, 0);
            listener.RecordObservableInstruments();
        }

        return Interlocked.Read(ref _openConnections);
    }

    private static async Task PrintAsync(MeterListener listener, string name, int concurrency, Func<Task<double[]>> measure)
    {
        using var process = Process.GetCurrentProcess();
        var cpu = process.TotalProcessorTime;
        var allocated = GC.GetTotalAllocatedBytes(precise: true);
        var startedAt = Stopwatch.GetTimestamp();
        var latencies = await measure();
        var elapsed = Stopwatch.GetElapsedTime(startedAt);
        allocated = GC.GetTotalAllocatedBytes(precise: true) - allocated;
        process.Refresh();
        cpu = process.TotalProcessorTime - cpu;
        Array.Sort(latencies);
        double Percentile(double value) => latencies[(int)((latencies.Length - 1) * value)];
        Console.WriteLine(string.Create(
            CultureInfo.InvariantCulture,
            $"| {name} | {concurrency} | {latencies.Length / elapsed.TotalSeconds:F0} | {Percentile(0.5):F2} | {Percentile(0.95):F2} | {Percentile(0.99):F2} | {cpu.TotalMicroseconds / latencies.Length:F0} | {allocated / 1024.0 / latencies.Length:F1} | {CountConnections(listener)} |"));
    }
}
