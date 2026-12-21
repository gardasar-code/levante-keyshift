using System.Security.Cryptography;
using Levante.Keyshift.Diagnostics;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Policies;

/// <summary>
/// Хранит действующий снимок. Обновление заменяет ссылку атомарно и только после полной проверки, иначе остаётся
/// прежний снимок, а оператор видит запись в журнале и метрику.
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

    /// <exception cref="OptionsValidationException">Стартовая конфигурация некорректна.</exception>
    /// <exception cref="PlatformNotSupportedException">Платформа не поддерживает AES-GCM.</exception>
    public PolicySnapshotHolder(
        KeyshiftOptionsSource source,
        IEnumerable<IKeyWrappingProvider> providers,
        KeyshiftTelemetry telemetry,
        ILogger<PolicySnapshotHolder> logger)
    {
        if (!AesGcm.IsSupported)
        {
            throw new PlatformNotSupportedException("LKS5200: платформа не поддерживает AES-GCM.");
        }

        _source = source;
        _providers = [.. providers];
        _telemetry = telemetry;
        _logger = logger;
        _current = PolicySnapshot.TryCreate(source.Load(), _providers, out var errors)
            ?? throw new OptionsValidationException(nameof(KeyshiftOptions), typeof(KeyshiftOptions), errors);
        _subscription = source.OnChange(Reload);
    }

    public PolicySnapshot Current => _current;

    public void Dispose() => _subscription?.Dispose();

    private void Reload()
    {
        // Блокировка упорядочивает параллельные уведомления: последним останется самый новый снимок.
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
#pragma warning disable CA1031 // Исключение в потоке перезагрузки конфигурации завершило бы процесс приложения.
            catch (Exception exception)
#pragma warning restore CA1031
            {
                // Сообщение привязчика содержит значение настройки, поэтому в журнал попадает только тип.
                errors = [$"LKS5217: значение настройки не удалось прочитать ({exception.GetType().Name})."];
            }

            _telemetry.RecordPolicyReload(isApplied: false);
            LogRejected(_logger, string.Join(' ', errors));
        }
    }

    [LoggerMessage(EventId = 1, Level = LogLevel.Information, Message = "Политика Keyshift обновлена.")]
    private static partial void LogReloaded(ILogger logger);

    [LoggerMessage(
        EventId = 2,
        Level = LogLevel.Error,
        Message = "Обновление политики Keyshift отклонено, действует прежняя политика. {Errors}")]
    private static partial void LogRejected(ILogger logger, string errors);
}
