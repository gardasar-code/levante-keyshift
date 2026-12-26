using System.Text.RegularExpressions;
using Levante.Keyshift;
using Levante.Keyshift.Samples.CustomAdapter;
using Microsoft.Extensions.Options;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Registration of the sample adapter.</summary>
public static partial class LocalFileKmsServiceCollectionExtensions
{
    /// <summary>
    /// Adds a KMS that keeps its keys in a local file. Not for production: see <see cref="LocalFileKeyWrappingProvider"/>.
    /// Called once per file.
    /// </summary>
    /// <param name="services">Service collection.</param>
    /// <param name="providerId">Logical name referenced by policies.</param>
    /// <param name="configure">Options setup.</param>
    /// <returns>The same collection.</returns>
    /// <remarks>
    /// The host checks the options at startup. It does not check that the file exists: an application must be able to start while
    /// its KMS is unavailable.
    /// </remarks>
    public static IServiceCollection AddKeyshiftLocalFileKms(
        this IServiceCollection services, string providerId, Action<LocalFileKmsOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentNullException.ThrowIfNull(configure);

        // The options are named after the provider: two registrations do not mix. Error texts name the option, not its value.
        services.AddOptions<LocalFileKmsOptions>(providerId)
            .Configure(configure)
            .Validate(static x => Path.IsPathFullyQualified(x.KeysFile ?? ""), "KeysFile must be a full path.")
            .Validate(static x => x.KeyIds.Count > 0, "KeyIds contains no keys.")
            .Validate(static x => x.KeyIds.All(IsValidKeyId), "KeyIds contains a name that does not match [a-z][a-z0-9-]{0,62}.")
            .ValidateOnStart();
        return services.AddSingleton<IKeyWrappingProvider>(provider => new LocalFileKeyWrappingProvider(
            providerId, provider.GetRequiredService<IOptionsMonitor<LocalFileKmsOptions>>().Get(providerId)));
    }

    /// <summary>The core accepts only such names in policies.</summary>
    internal static bool IsValidKeyId(string? keyId) => keyId is not null && KeyIdPattern().IsMatch(keyId);

    [GeneratedRegex(@"^[a-z][a-z0-9-]{0,62}\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();
}
