using System.Globalization;
using System.Security.Cryptography;

namespace Levante.Keyshift.Samples.AppHost;

internal static class DevelopmentTokenExtensions
{
    /// <summary>
    /// Creates a random tenant and a random token for each name. The token goes to the file <c>{name}.token</c>, and the
    /// application gets only its path, like with the KMS tokens.
    /// </summary>
    public static IResourceBuilder<T> WithDevelopmentTokens<T>(
        this IResourceBuilder<T> builder, string directory, params string[] names)
        where T : IResourceWithEnvironment
    {
        foreach (var (index, name) in names.Index())
        {
            var file = GetTokenFile(directory, name);
            // The model of the stand is built synchronously, before anything runs.
            TransitAdmin.WriteTokenFileAsync(file, RandomNumberGenerator.GetHexString(64, lowercase: true), CancellationToken.None)
                .GetAwaiter().GetResult();
            var prefix = string.Create(CultureInfo.InvariantCulture, $"DevelopmentTokens__{index}__");
            builder.WithEnvironment($"{prefix}TenantId", Guid.NewGuid().ToString()).WithEnvironment($"{prefix}TokenFile", file);
        }

        return builder;
    }

    public static string GetTokenFile(string directory, string name) => Path.Combine(directory, $"{name}.token");
}
