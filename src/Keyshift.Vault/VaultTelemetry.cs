using System.Diagnostics.Metrics;

namespace Levante.Keyshift.Vault;

/// <summary>Имена источников телеметрии адаптера.</summary>
public static class VaultTransitDiagnostics
{
    /// <summary>Имя <see cref="Meter"/>.</summary>
    public const string MeterName = "Levante.Keyshift.Vault";
}

/// <summary>Метрики HTTP-запросов к Transit. Имена ключей и адреса в атрибуты не входят.</summary>
internal sealed class VaultTelemetry : IDisposable
{
    private readonly Meter? _ownedMeter;
    private readonly Histogram<double> _duration;
    private readonly Counter<long> _retries;
    private readonly Counter<long> _overloads;
    private readonly KeyValuePair<string, object?> _provider;

    public VaultTelemetry(string providerId, IMeterFactory? factory)
    {
        _provider = new KeyValuePair<string, object?>("provider.id", providerId);
        _ownedMeter = factory is null ? new Meter(VaultTransitDiagnostics.MeterName) : null;
        var meter = _ownedMeter ?? factory!.Create(VaultTransitDiagnostics.MeterName);
        _duration = meter.CreateHistogram(
            "keyshift.vault.request.duration",
            unit: "s",
            description: "Длительность одной попытки запроса к Transit.",
            advice: new InstrumentAdvice<double>
            {
                HistogramBucketBoundaries = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
            });
        _retries = meter.CreateCounter<long>(
            "keyshift.vault.retries", unit: "{retry}", description: "Повторы запросов к Transit.");
        _overloads = meter.CreateCounter<long>(
            "keyshift.vault.overloads", unit: "{operation}", description: "Операции, отклонённые локальной очередью.");
    }

    /// <param name="operation">encrypt, decrypt или rewrap.</param>
    /// <param name="status">Код HTTP, <c>timeout</c>, <c>canceled</c> или <c>connection_error</c>.</param>
    /// <param name="duration">Длительность попытки.</param>
    public void RecordRequest(string operation, string status, TimeSpan duration) =>
        _duration.Record(duration.TotalSeconds, _provider, new("operation", operation), new("status", status));

    public void RecordRetry(string operation) => _retries.Add(1, _provider, new("operation", operation));

    public void RecordOverload() => _overloads.Add(1, _provider);

    public void Dispose() => _ownedMeter?.Dispose();
}
