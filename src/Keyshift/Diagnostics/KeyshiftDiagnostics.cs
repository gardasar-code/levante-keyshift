namespace Levante.Keyshift;

/// <summary>Имена источников телеметрии для подключения к OpenTelemetry.</summary>
public static class KeyshiftDiagnostics
{
    /// <summary>Имя <see cref="System.Diagnostics.Metrics.Meter"/>.</summary>
    public const string MeterName = "Levante.Keyshift";

    /// <summary>Имя <see cref="System.Diagnostics.ActivitySource"/>.</summary>
    public const string ActivitySourceName = "Levante.Keyshift";
}
