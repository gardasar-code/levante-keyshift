using System.Text.RegularExpressions;

namespace Levante.Keyshift.Vault;

/// <summary>Проверка настроек. Тексты ошибок содержат имена свойств, но не их значения.</summary>
internal static partial class VaultTransitOptionsValidator
{
    public const string TenantMarker = "{tenant}";

    private const string SampleTenant = "00000000000000000000000000000000";

    public static List<string> Validate(VaultTransitOptions options)
    {
        var errors = new List<string>();
        void Check(bool isValid, string error)
        {
            if (!isValid)
            {
                errors.Add(error);
            }
        }

        Check(
            options.Address is { IsAbsoluteUri: true, AbsolutePath: "/", Query: "", Fragment: "", UserInfo: "" },
            "LKS5401: Address должен быть абсолютным адресом без пути, параметров и учётных данных.");
        Check(
            options.Address is not { IsAbsoluteUri: true } address
            || address.Scheme == Uri.UriSchemeHttps
            || (address.Scheme == Uri.UriSchemeHttp && options.AllowInsecureHttp),
            "LKS5402: требуется HTTPS. HTTP допустим только при AllowInsecureHttp.");
        Check(MountPattern().IsMatch(options.Mount), "LKS5403: Mount содержит недопустимые символы.");
        Check(
            options.Namespace is null || MountPattern().IsMatch(options.Namespace.TrimEnd('/')),
            "LKS5404: Namespace содержит недопустимые символы.");
        Check(!string.IsNullOrWhiteSpace(options.TokenFile), "LKS5405: TokenFile не задан.");
        Check(
            options.CaCertificateFile is null || File.Exists(options.CaCertificateFile),
            "LKS5406: файл CaCertificateFile не найден.");
        Check(
            options.OperationTimeout > TimeSpan.Zero
            && options.OperationTimeout <= TimeSpan.FromMinutes(5)
            && options.TokenRefreshInterval >= TimeSpan.Zero
            && options.RetryBaseDelay >= TimeSpan.Zero
            && options.RetryBaseDelay <= TimeSpan.FromMinutes(1),
            "LKS5407: OperationTimeout, TokenRefreshInterval или RetryBaseDelay вне допустимых границ.");
        Check(
            options is { MaxRetries: >= 0 and <= 10, MaxConcurrency: > 0, MaxQueueLength: >= 0 },
            "LKS5408: MaxRetries, MaxConcurrency или MaxQueueLength вне допустимых границ.");
        Check(options.Keys.Count > 0, "LKS5409: Keys не содержит ни одного ключа.");

        for (var index = 0; index < options.Keys.Count; index++)
        {
            var key = options.Keys[index];
            Check(
                KeyIdPattern().IsMatch(Substitute(key.KeyId)) && CountMarkers(key.KeyId) <= 1,
                $"LKS5410: Keys[{index}].KeyId не соответствует [a-z][a-z0-9-]{{0,62}}.");
            Check(
                KeyNamePattern().IsMatch(Substitute(key.TransitKeyName)) && !key.TransitKeyName.Contains("..", StringComparison.Ordinal),
                $"LKS5411: Keys[{index}].TransitKeyName содержит недопустимые символы.");
            Check(
                CountMarkers(key.KeyId) == CountMarkers(key.TransitKeyName),
                $"LKS5412: Keys[{index}]: {{tenant}} должен быть в обоих именах или ни в одном.");
        }

        Check(
            options.Keys.Select(static x => x.KeyId).Distinct(StringComparer.Ordinal).Count() == options.Keys.Count,
            "LKS5413: Keys содержит повторяющиеся KeyId.");
        return errors;
    }

    private static int CountMarkers(string name) => name.Split(TenantMarker).Length - 1;

    private static string Substitute(string name) => name.Replace(TenantMarker, SampleTenant, StringComparison.Ordinal);

    [GeneratedRegex(@"^[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*\z", RegexOptions.CultureInvariant)]
    private static partial Regex MountPattern();

    [GeneratedRegex(@"^[a-z][a-z0-9-]{0,62}\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdPattern();

    [GeneratedRegex(@"^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}\z", RegexOptions.CultureInvariant)]
    private static partial Regex KeyNamePattern();
}
