namespace Levante.Keyshift;

/// <summary>Telemetry source names for wiring up OpenTelemetry.</summary>
public static class KeyshiftDiagnostics
{
    /// <summary>Name of the <see cref="System.Diagnostics.Metrics.Meter"/>.</summary>
    public const string MeterName = "Levante.Keyshift";

    /// <summary>Name of the <see cref="System.Diagnostics.ActivitySource"/>.</summary>
    public const string ActivitySourceName = "Levante.Keyshift";
}
