using System.Security.Cryptography;
using Levante.Keyshift.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Policies;

/// <summary>
/// Holds the current snapshot. An update replaces the reference atomically and only after full validation;
/// otherwise the previous snapshot remains, and the operator sees a log entry and a metric.
/// </summary>
internal sealed partial class PolicySnapshotHolder : IDisposable
{
    private readonly Lock _reloadGate = new();
    private readonly KeyshiftOptionsSource _source;
    private readonly IKeyWrappingProvider[] _providers;
    private readonly KeyshiftTelemetry _telemetry;
    private readonly ILogger _logger;
    private readonly IDisposable? _subscription;
    private volatile PolicySnapshot _current;

    /// <exception cref="OptionsValidationException">The startup configuration is invalid.</exception>
    /// <exception cref="PlatformNotSupportedException">The platform does not support AES-GCM.</exception>
    public PolicySnapshotHolder(
        KeyshiftOptionsSource source,
        IEnumerable<IKeyWrappingProvider> providers,
        KeyshiftTelemetry telemetry,
        ILogger<PolicySnapshotHolder> logger)
    {
        if (!AesGcm.IsSupported)
        {
            throw new PlatformNotSupportedException("LKS5200: the platform does not support AES-GCM.");
        }

        _source = source;
        _providers = [.. providers];
        _telemetry = telemetry;
        _logger = logger;

        // The subscription comes first, otherwise a change during the load would be lost. Its handler waits for the lock.
        _subscription = source.OnChange(Reload);
        try
        {
            lock (_reloadGate)
            {
                _current = PolicySnapshot.TryCreate(source.Load(), _providers, out var errors)
                    ?? throw new OptionsValidationException(nameof(KeyshiftOptions), typeof(KeyshiftOptions), errors);
            }
        }
        catch
        {
            // Outside the lock: disposal waits for a running handler.
            _subscription?.Dispose();
            throw;
        }
    }

    public PolicySnapshot Current => _current;

    public void Dispose() => _subscription?.Dispose();

    private void Reload()
    {
        // The lock orders concurrent notifications: the newest snapshot is the one that remains last.
        lock (_reloadGate)
        {
            IReadOnlyList<string> errors;
            try
            {
                if (PolicySnapshot.TryCreate(_source.Load(), _providers, out errors) is { } snapshot)
                {
                    _current = snapshot;
                    _telemetry.RecordPolicyReload(isApplied: true);
                    LogReloaded(_logger);
                    return;
                }
            }
            catch (OptionsValidationException exception)
            {
                errors = [.. exception.Failures];
            }
#pragma warning disable CA1031 // An exception on the configuration reload thread would terminate the application process.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                // The binder's message contains the option value, so only the type goes to the log.
                errors = [$"LKS5217: the settings could not be read ({exception.GetType().Name})."];
            }

            _telemetry.RecordPolicyReload(isApplied: false);
            LogRejected(_logger, string.Join(' ', errors));
        }
    }

    [LoggerMessage(EventId = 1, Level = LogLevel.Information, Message = "Keyshift policy reloaded.")]
    private static partial void LogReloaded(ILogger logger);

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Error,
        Message = "Keyshift policy reload rejected; the previous policy remains in effect. {Errors}")]
    private static partial void LogRejected(ILogger logger, string errors);
}
