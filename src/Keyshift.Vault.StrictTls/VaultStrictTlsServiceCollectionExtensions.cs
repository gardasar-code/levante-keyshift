using System.Diagnostics.CodeAnalysis;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registration of a Transit provider with a TLS mode.</summary>
[Experimental(StrictTlsDiagnostics.ExperimentalId)]
public static class KeyshiftVaultStrictTlsServiceCollectionExtensions
{
    /// <summary>
    /// Adds a Transit provider with the given TLS mode. Use it instead of
    /// <see cref="KeyshiftVaultServiceCollectionExtensions.AddKeyshiftVaultTransit(IServiceCollection, string, Action{VaultTransitOptions})"/>,
    /// once per server. Other providers and other connections of the process do not change.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <param name="providerId">Logical name referenced by policies.</param>
    /// <param name="configure">Connection setup.</param>
    /// <param name="tlsMode">TLS mode of this provider.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>The options are validated at host startup together with the policies.</remarks>
    public static IServiceCollection AddKeyshiftVaultTransit(
        this IServiceCollection services, string providerId, Action<VaultTransitOptions> configure, VaultTlsMode tlsMode)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentNullException.ThrowIfNull(configure);
        return tlsMode switch
        {
            VaultTlsMode.SystemDefault => services.AddKeyshiftVaultTransit(providerId, configure),
            VaultTlsMode.RequireX25519MLKEM768 => services.AddProvider(providerId, configure, new StrictTlsConnector()),
            _ => throw new ArgumentOutOfRangeException(nameof(tlsMode), tlsMode, "Unknown TLS mode."),
        };
    }
}
