using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Benchmarks;

/// <summary>
/// Нагрузка на реальный Transit стенда: закрытая модель (1, 16, 64 потока) и поток 1000 чтений и 1000 записей в секунду.
/// </summary>
internal static class TransitLoad
{
    private static readonly TimeSpan Warmup = TimeSpan.FromSeconds(0.5);
    private static readonly TimeSpan Duration = TimeSpan.FromSeconds(2);
    private static readonly EncryptionContext Context = EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1");

    public static async Task RunAsync(Uri address, string tokenFile)
    {
        await using var services = new ServiceCollection()
            .AddKeyshiftVaultTransit("kms", options =>
            {
                options.Address = address;
                options.AllowInsecureHttp = address.IsLoopback;
                options.TokenFile = tokenFile;
                options.Keys.Add(new VaultTransitKeyOptions { KeyId = "profile-key", TransitKeyName = "profile" });
            })
            .AddKeyshift(static options => options.Policies.Add(new PolicyOptions
            {
                Purpose = "profile.email",
                Write = new RouteOptions { ProviderId = "kms", KeyId = "profile-key" },
            }))
            .BuildServiceProvider();
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();

        Console.WriteLine("| Операция | Размер | Потоки | Операций/с | p50, мс | p95, мс | p99, мс | Ошибки |");
        Console.WriteLine("|---|---:|---:|---:|---:|---:|---:|---:|");
        foreach (var size in new[] { 256, 4096, 65536 })
        {
            var plaintext = RandomNumberGenerator.GetBytes(size);
            var envelope = await encryptor.EncryptAsync(plaintext, Context);
            foreach (var concurrency in new[] { 1, 16, 64 })
            {
                await RunClosedAsync("запись", size, concurrency, () => encryptor.EncryptAsync(plaintext, Context));
                await RunClosedAsync("чтение", size, concurrency, () => ReadAsync(encryptor, envelope));
            }
        }

        var data = RandomNumberGenerator.GetBytes(4096);
        var record = await encryptor.EncryptAsync(data, Context);
        await RunOpenAsync(
            2000, i => i % 2 == 0 ? encryptor.EncryptAsync(data, Context) : ReadAsync(encryptor, record));
    }

    private static async Task ReadAsync(IEnvelopeEncryptor encryptor, byte[] envelope)
    {
        using var plaintext = await encryptor.DecryptAsync(envelope, Context);
    }

    private static async Task RunClosedAsync(string name, int size, int concurrency, Func<Task> operation)
    {
        await MeasureAsync(Warmup);
        var (latencies, errors, elapsed) = await MeasureAsync(Duration);
        Print(name, size, concurrency.ToString(System.Globalization.CultureInfo.InvariantCulture), latencies, errors, elapsed);

        async Task<(double[] Latencies, int Errors, TimeSpan Elapsed)> MeasureAsync(TimeSpan duration)
        {
            var latencies = new ConcurrentBag<double>();
            var errors = 0;
            var startedAt = Stopwatch.GetTimestamp();
            await Task.WhenAll(Enumerable.Range(0, concurrency).Select(_ => Task.Run(async () =>
            {
                while (Stopwatch.GetElapsedTime(startedAt) < duration)
                {
                    if (await TimeAsync(operation, Stopwatch.GetTimestamp()) is { } latency)
                    {
                        latencies.Add(latency);
                    }
                    else
                    {
                        Interlocked.Increment(ref errors);
                    }
                }
            })));
            return ([.. latencies], errors, Stopwatch.GetElapsedTime(startedAt));
        }
    }

    /// <summary>Открытая модель: операции начинаются по расписанию, задержка считается от запланированного момента.</summary>
    private static async Task RunOpenAsync(int rate, Func<int, Task> operation)
    {
        const int seconds = 5;
        var latencies = new ConcurrentBag<double>();
        var errors = 0;
        var tasks = new List<Task>(rate * seconds);
        var startedAt = Stopwatch.GetTimestamp();
        using var timer = new PeriodicTimer(TimeSpan.FromMilliseconds(1));
        while (tasks.Count < rate * seconds)
        {
            await timer.WaitForNextTickAsync();
            var due = Math.Min((int)(Stopwatch.GetElapsedTime(startedAt).TotalSeconds * rate), rate * seconds);
            while (tasks.Count < due)
            {
                var index = tasks.Count;
                var plannedAt = startedAt + (index * Stopwatch.Frequency / rate);
                tasks.Add(Task.Run(async () =>
                {
                    if (await TimeAsync(() => operation(index), plannedAt) is { } latency)
                    {
                        latencies.Add(latency);
                    }
                    else
                    {
                        Interlocked.Increment(ref errors);
                    }
                }));
            }
        }

        await Task.WhenAll(tasks);
        Print("1000 чт. + 1000 зап./с", 4096, "поток", [.. latencies], errors, Stopwatch.GetElapsedTime(startedAt));
    }

    private static async Task<double?> TimeAsync(Func<Task> operation, long startedAt)
    {
        try
        {
            await operation();
            return Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
        }
        catch (KeyshiftException)
        {
            return null;
        }
    }

    private static void Print(string name, int size, string concurrency, double[] latencies, int errors, TimeSpan elapsed)
    {
        Array.Sort(latencies);
        double Percentile(double value) => latencies.Length == 0 ? double.NaN : latencies[(int)((latencies.Length - 1) * value)];
        Console.WriteLine(string.Create(
            System.Globalization.CultureInfo.InvariantCulture,
            $"| {name} | {size} | {concurrency} | {latencies.Length / elapsed.TotalSeconds:F0} | {Percentile(0.5):F2} | {Percentile(0.95):F2} | {Percentile(0.99):F2} | {errors} |"));
    }
}
