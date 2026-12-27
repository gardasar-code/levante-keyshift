using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Levante.Keyshift.Vault;

/// <summary>Adapter telemetry source names.</summary>
public static class VaultTransitDiagnostics
{
    /// <summary>Name of the <see cref="Meter"/>.</summary>
    public const string MeterName = "Levante.Keyshift.Vault";
}

/// <summary>Metrics of HTTP requests to Transit. Key names and addresses are not included in attributes.</summary>
internal sealed class VaultTelemetry : IDisposable
{
    /// <summary>
    /// Name of the core's <see cref="ActivitySource"/>. The adapter does not reference the core, a test keeps the names equal.
    /// </summary>
    internal const string SdkSourceName = "Levante.Keyshift";

    private const string UnknownTlsGroup = "unknown";
    private const string SystemDefaultTlsMode = "system_default";

    private readonly Meter? _ownedMeter;
    private readonly Histogram<double> _duration;
    private readonly Counter<long> _retries;
    private readonly Counter<long> _overloads;
    private readonly Counter<long> _reloads;
    private readonly KeyValuePair<string, object?> _provider;
    private volatile string _tlsGroup = UnknownTlsGroup;
    private volatile bool _isDisposed;

    public VaultTelemetry(string providerId, IMeterFactory? factory, string tlsMode = SystemDefaultTlsMode)
    {
        _provider = new KeyValuePair<string, object?>("provider.id", providerId);
        _ownedMeter = factory is null ? new Meter(VaultTransitDiagnostics.MeterName) : null;
        var meter = _ownedMeter ?? factory!.Create(VaultTransitDiagnostics.MeterName);
        _duration = meter.CreateHistogram(
            "keyshift.vault.request.duration",
            unit: "s",
            description: "Duration of a single Transit request attempt.",
            advice: new InstrumentAdvice<double>
            {
                HistogramBucketBoundaries = [0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
            });
        _retries = meter.CreateCounter<long>(
            "keyshift.vault.retries", unit: "{retry}", description: "Transit request retries.");
        _overloads = meter.CreateCounter<long>(
            "keyshift.vault.overloads", unit: "{operation}", description: "Operations rejected by the local queue.");
        _reloads = meter.CreateCounter<long>(
            "keyshift.vault.reloads", unit: "{reload}", description: "Reloads of changed client certificate and token files.");
        meter.CreateObservableGauge(
            "keyshift.vault.tls.info",
            () => _isDisposed
                ? Array.Empty<Measurement<int>>()
                : [new Measurement<int>(1, _provider, new("tls.mode", tlsMode), new("tls.group", _tlsGroup))],
            unit: "{provider}",
            description: "Always 1. The attributes are the TLS mode and the key exchange group of the latest connection.");
    }

    /// <summary>Mode of a provider that uses the TLS of the platform. .NET does not show its group.</summary>
    public static string GetPlatformTlsMode(Uri address) => address.Scheme == Uri.UriSchemeHttps ? SystemDefaultTlsMode : "none";

    /// <param name="operation">encrypt, decrypt, rewrap or hmac.</param>
    /// <param name="status">HTTP status code, <c>timeout</c>, <c>canceled</c> or <c>connection_error</c>.</param>
    /// <param name="duration">Attempt duration.</param>
    public void RecordRequest(string operation, string status, TimeSpan duration) =>
        _duration.Record(duration.TotalSeconds, _provider, new("operation", operation), new("status", status));

    /// <param name="operation">encrypt, decrypt, rewrap or hmac.</param>
    /// <param name="reason"><c>backoff</c> or <c>token_refresh</c>.</param>
    public void RecordRetry(string operation, string reason) =>
        _retries.Add(1, _provider, new("operation", operation), new("reason", reason));

    /// <param name="group">Group of a new connection.</param>
    public void RecordTlsGroup(string group) => _tlsGroup = group;

    public void RecordOverload() => _overloads.Add(1, _provider);

    /// <summary>Not called for the first load and for files that have not changed.</summary>
    /// <param name="kind">client_certificate or token.</param>
    /// <param name="isApplied"><see langword="false"/> if the files could not be loaded and the previous value stays.</param>
    public void RecordReload(string kind, bool isApplied) =>
        _reloads.Add(1, _provider, new("kind", kind), new("outcome", isApplied ? "applied" : "failed"));

    /// <summary>
    /// Adds an event with the request identifier to the current span if the SDK created it. Other spans belong to the
    /// application and are not changed. The identifier is unique, so it never goes into metrics.
    /// </summary>
    /// <param name="operation">encrypt, decrypt, rewrap or hmac.</param>
    /// <param name="response">Body of a successful response. It may hold a data key.</param>
    public static void RecordResponse(string operation, ReadOnlySpan<byte> response)
    {
        if (Activity.Current is { IsAllDataRequested: true, Source.Name: SdkSourceName } activity
            && TransitJson.ReadRequestId(response) is { } requestId)
        {
            activity.AddEvent(new ActivityEvent("keyshift.vault.response", tags: new ActivityTagsCollection
            {
                { "keyshift.vault.operation", operation },
                { "keyshift.vault.request_id", requestId },
            }));
        }
    }

    /// <summary>A meter of the application's factory outlives the provider, so the gauge has to stop by itself.</summary>
    public void Dispose()
    {
        _isDisposed = true;
        _ownedMeter?.Dispose();
    }
}
