using System.Diagnostics.Metrics;
using Levante.Keyshift;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Transit adapter registration.</summary>
public static class KeyshiftVaultServiceCollectionExtensions
{
    /// <summary>Adds a Transit provider. Called once per server.</summary>
    /// <param name="services">Service collection.</param>
    /// <param name="providerId">Logical name referenced by policies.</param>
    /// <param name="configure">Connection setup.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>The options are validated at host startup together with the policies.</remarks>
    public static IServiceCollection AddKeyshiftVaultTransit(
        this IServiceCollection services, string providerId, Action<VaultTransitOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentNullException.ThrowIfNull(configure);
        return services.AddProvider(providerId, configure, connector: null);
    }

    /// <summary>Adds a Transit provider with options from configuration.</summary>
    /// <param name="services">Service collection.</param>
    /// <param name="providerId">Logical name referenced by policies.</param>
    /// <param name="configuration">
    /// Section with <see cref="VaultTransitOptions"/> settings. An unknown name in it is an error at host startup.
    /// </param>
    /// <returns>The same collection.</returns>
    public static IServiceCollection AddKeyshiftVaultTransit(
        this IServiceCollection services, string providerId, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return services.AddKeyshiftVaultTransit(providerId, options =>
        {
            var settings = VaultTransitOptionsValidator.Schema.Read(configuration, "LKS5422", out var errors);
            if (errors.Count > 0)
            {
                throw new OptionsValidationException(providerId, typeof(VaultTransitOptions), errors);
            }

            settings.Bind(options);
        });
    }

    /// <param name="services">Service collection.</param>
    /// <param name="providerId">Logical name referenced by policies.</param>
    /// <param name="configure">Connection setup.</param>
    /// <param name="connector">Replacement of the platform TLS for this provider only.</param>
    internal static IServiceCollection AddProvider(
        this IServiceCollection services, string providerId, Action<VaultTransitOptions> configure, ITlsConnector? connector)
    {
        // Each provider has its own HTTP client: tokens, headers and TLS trust cannot mix.
        return services.AddSingleton<IKeyWrappingProvider>(provider =>
        {
            var options = new VaultTransitOptions();
            configure(options);
            return new VaultTransitProvider(
                providerId,
                options,
                provider.GetService<IMeterFactory>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System,
                connector);
        });
    }
}
