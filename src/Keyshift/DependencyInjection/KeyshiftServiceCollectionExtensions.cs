using System.Diagnostics.Metrics;
using Levante.Keyshift;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Policies;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Регистрация Levante.Keyshift.</summary>
public static class KeyshiftServiceCollectionExtensions
{
    /// <summary>
    /// Регистрирует <see cref="IEnvelopeEncryptor"/> и <see cref="IEnvelopeMigrator"/> с настройками из конфигурации.
    /// Изменение конфигурации применяется без перезапуска, невалидное изменение отклоняется.
    /// </summary>
    /// <param name="services">Коллекция служб.</param>
    /// <param name="configuration">Секция с настройками <see cref="KeyshiftOptions"/>.</param>
    /// <returns>Та же коллекция.</returns>
    /// <remarks>Провайдеры KMS регистрируются отдельно как <see cref="IKeyWrappingProvider"/>.</remarks>
    public static IServiceCollection AddKeyshift(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return services.AddCore(new KeyshiftOptionsSource(configuration, configure: null));
    }

    /// <summary>
    /// Регистрирует <see cref="IEnvelopeEncryptor"/> и <see cref="IEnvelopeMigrator"/> с постоянными настройками.
    /// </summary>
    /// <param name="services">Коллекция служб.</param>
    /// <param name="configure">Настройка.</param>
    /// <returns>Та же коллекция.</returns>
    public static IServiceCollection AddKeyshift(this IServiceCollection services, Action<KeyshiftOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(configure);
        return services.AddCore(new KeyshiftOptionsSource(section: null, configure));
    }

    private static IServiceCollection AddCore(this IServiceCollection services, KeyshiftOptionsSource source)
    {
        ArgumentNullException.ThrowIfNull(services);
        if (services.Any(static x => x.ServiceType == typeof(KeyshiftOptionsSource)))
        {
            throw new InvalidOperationException("LKS5218: AddKeyshift уже вызван для этой коллекции служб.");
        }

        services.AddSingleton(source);
        services.TryAddSingleton(static provider => new KeyshiftTelemetry(provider.GetService<IMeterFactory>()));
        services.TryAddSingleton(static provider => new PolicySnapshotHolder(
            provider.GetRequiredService<KeyshiftOptionsSource>(),
            provider.GetServices<IKeyWrappingProvider>(),
            provider.GetRequiredService<KeyshiftTelemetry>(),
            provider.GetService<ILogger<PolicySnapshotHolder>>() ?? NullLogger<PolicySnapshotHolder>.Instance));
        services.TryAddSingleton<IEnvelopeEncryptor, EnvelopeEncryptor>();
        services.TryAddSingleton<IEnvelopeMigrator, EnvelopeMigrator>();

        // Создание держателя проверяет конфигурацию. Хост делает это при старте, до приёма запросов.
        services.AddOptions<StartupCheck>()
            .Validate<PolicySnapshotHolder>(static (_, holder) => holder.Current is not null)
            .ValidateOnStart();
        return services;
    }

    /// <summary>Пустой тип настроек, через который хост запускает проверку при старте.</summary>
    private sealed class StartupCheck;
}
