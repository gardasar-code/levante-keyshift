using System.Diagnostics.CodeAnalysis;
using Levante.Keyshift;
using Levante.Keyshift.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection.Extensions;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registration of the Entity Framework Core helper.</summary>
[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
public static class KeyshiftEntityFrameworkCoreServiceCollectionExtensions
{
    /// <summary>
    /// Registers <see cref="IEntityEncryptor"/>. The <see cref="IEnvelopeEncryptor"/> that it uses is registered by <c>AddKeyshift</c>.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <returns>The same collection.</returns>
    public static IServiceCollection AddKeyshiftEntityFrameworkCore(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        services.TryAddSingleton<IEntityEncryptor, EntityEncryptor>();
        return services;
    }
}
