using System.Diagnostics.Metrics;
using Levante.Keyshift;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Policies;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Levante.Keyshift registration.</summary>
public static class KeyshiftServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IEnvelopeEncryptor"/> and <see cref="IEnvelopeMigrator"/> with options from configuration.
    /// Configuration changes are applied without a restart; an invalid change is rejected.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <param name="configuration">Section with <see cref="KeyshiftOptions"/> settings.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>KMS providers are registered separately as <see cref="IKeyWrappingProvider"/>.</remarks>
    public static IServiceCollection AddKeyshift(this IServiceCollection services, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return services.AddCore(new KeyshiftOptionsSource(configuration, configure: null));
    }

    /// <summary>
    /// Registers <see cref="IEnvelopeEncryptor"/> and <see cref="IEnvelopeMigrator"/> with fixed options.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <param name="configure">Configuration delegate.</param>
    /// <returns>The same collection.</returns>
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
            throw new InvalidOperationException("LKS5218: AddKeyshift has already been called for this service collection.");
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
        services.TryAddSingleton<ISearchIndexer, SearchIndexer>();

        // Creating the holder validates the configuration. The host does this at startup, before accepting requests.
        services.AddOptions<StartupCheck>()
            .Validate<PolicySnapshotHolder>(static (_, holder) => holder.Current is not null)
            .ValidateOnStart();
        return services;
    }

    /// <summary>Empty options type through which the host runs validation at startup.</summary>
    private sealed class StartupCheck;
}
