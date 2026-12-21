using System.Diagnostics;
using System.Diagnostics.Metrics;

namespace Levante.Keyshift.Diagnostics;

/// <summary>Метрики и трассировка ядра. Атрибуты берутся только из ограниченных наборов.</summary>
internal sealed class KeyshiftTelemetry : IDisposable
{
    private static readonly ActivitySource Source = new(KeyshiftDiagnostics.ActivitySourceName);

    private readonly Meter? _ownedMeter;
    private readonly Histogram<double> _duration;
    private readonly Counter<long> _migrations;
    private readonly Counter<long> _policyReloads;

    public KeyshiftTelemetry(IMeterFactory? factory = null)
    {
        // Meter из фабрики принадлежит фабрике и освобождается вместе с ней.
        _ownedMeter = factory is null ? new Meter(KeyshiftDiagnostics.MeterName) : null;
        var meter = _ownedMeter ?? factory!.Create(KeyshiftDiagnostics.MeterName);
        _duration = meter.CreateHistogram(
            "keyshift.operation.duration",
            unit: "s",
            description: "Длительность операций шифрования, расшифровки и миграции.",
            advice: new InstrumentAdvice<double>
            {
                HistogramBucketBoundaries = [0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
            });
        _migrations = meter.CreateCounter<long>(
            "keyshift.migrations", unit: "{envelope}", description: "Результаты миграции контейнеров.");
        _policyReloads = meter.CreateCounter<long>(
            "keyshift.policy.reloads", unit: "{reload}", description: "Попытки обновления политики.");
    }

    public Operation Start(string name) => new(this, name);

    public void RecordMigration(MigrationAction action) =>
        _migrations.Add(1, new KeyValuePair<string, object?>("action", action switch
        {
            MigrationAction.Unchanged => "unchanged",
            MigrationAction.Rewrapped => "rewrapped",
            _ => "reencrypted",
        }));

    public void RecordPolicyReload(bool isApplied) =>
        _policyReloads.Add(1, new KeyValuePair<string, object?>("outcome", isApplied ? "applied" : "rejected"));

    public void Dispose() => _ownedMeter?.Dispose();

    private static string GetOutcome(Exception? exception) => exception switch
    {
        null => "success",
        OperationCanceledException => "canceled",
        ArgumentException => "invalid_argument",
        KeyshiftException { Code: var code } => code switch
        {
            KeyshiftErrorCode.InvalidEnvelope => "invalid_envelope",
            KeyshiftErrorCode.UnsupportedFormat => "unsupported_format",
            KeyshiftErrorCode.AuthenticationFailed => "authentication_failed",
            KeyshiftErrorCode.PolicyViolation => "policy_violation",
            KeyshiftErrorCode.KeyUnavailable => "key_unavailable",
            KeyshiftErrorCode.ProviderUnavailable => "provider_unavailable",
            KeyshiftErrorCode.ProviderTimeout => "provider_timeout",
            KeyshiftErrorCode.ProviderRejected => "provider_rejected",
            KeyshiftErrorCode.Overloaded => "overloaded",
            _ => "error",
        },
        _ => "error",
    };

    /// <summary>Измерение одной операции.</summary>
    internal sealed class Operation : IDisposable
    {
        private readonly KeyshiftTelemetry _owner;
        private readonly string _name;
        private readonly long _startedAt = Stopwatch.GetTimestamp();
        private readonly Activity? _activity;
        private string? _providerId;
        private string? _route;
        private Exception? _exception;

        public Operation(KeyshiftTelemetry owner, string name)
        {
            _owner = owner;
            _name = name;
            _activity = Source.HasListeners() ? Source.StartActivity($"keyshift.{name}") : null;
        }

        /// <summary>Запоминает маршрут. Имя провайдера берётся из проверенной политики, а не из контейнера.</summary>
        public void SetRoute(string providerId, bool isWriteRoute)
        {
            _providerId = providerId;
            _route = isWriteRoute ? "write" : "read";
        }

        public void Fail(Exception exception) => _exception = exception;

        public void Dispose()
        {
            var outcome = GetOutcome(_exception);
            var tags = new TagList { { "operation", _name }, { "outcome", outcome } };
            if (_providerId is not null)
            {
                tags.Add("provider.id", _providerId);
                tags.Add("route", _route);
            }

            _owner._duration.Record(Stopwatch.GetElapsedTime(_startedAt).TotalSeconds, tags);
            if (_activity is null)
            {
                return;
            }

            foreach (var tag in tags)
            {
                _activity.SetTag($"keyshift.{tag.Key}", tag.Value);
            }

            if (_exception is not null)
            {
                _activity.SetStatus(ActivityStatusCode.Error, outcome);
            }

            _activity.Dispose();
        }
    }
}
