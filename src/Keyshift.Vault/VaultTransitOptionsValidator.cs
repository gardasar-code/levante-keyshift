using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.RegularExpressions;
using Levante.Keyshift.Settings;

namespace Levante.Keyshift.Vault;

/// <summary>Options validation. Error texts contain property names but not their values.</summary>
internal static partial class VaultTransitOptionsValidator
{
    public const string TenantMarker = "{tenant}";

    private const string SampleTenant = "00000000000000000000000000000000";

    /// <summary>Expected shape of the configuration section.</summary>
    public static SettingsNode Schema { get; } = SettingsNode.Section(new()
    {
        [nameof(VaultTransitOptions.Address)] = SettingsNode.Address,
        [nameof(VaultTransitOptions.Mount)] = SettingsNode.Text,
        [nameof(VaultTransitOptions.Namespace)] = SettingsNode.Text,
        [nameof(VaultTransitOptions.TokenFile)] = SettingsNode.Text,
        [nameof(VaultTransitOptions.TokenRefreshInterval)] = SettingsNode.Duration,
        [nameof(VaultTransitOptions.CaCertificateFile)] = SettingsNode.Text,
        [nameof(VaultTransitOptions.CertificateRevocationMode)] = SettingsNode.Choice<X509RevocationMode>(),
        [nameof(VaultTransitOptions.ClientCertificateFile)] = SettingsNode.Text,
        [nameof(VaultTransitOptions.ClientCertificateKeyFile)] = SettingsNode.Text,
        [nameof(VaultTransitOptions.AllowInsecureHttp)] = SettingsNode.Boolean,
        [nameof(VaultTransitOptions.EnableRewrap)] = SettingsNode.Boolean,
        [nameof(VaultTransitOptions.OperationTimeout)] = SettingsNode.Duration,
        [nameof(VaultTransitOptions.MaxRetries)] = SettingsNode.Integer,
        [nameof(VaultTransitOptions.RetryBaseDelay)] = SettingsNode.Duration,
        [nameof(VaultTransitOptions.MaxConcurrency)] = SettingsNode.Integer,
        [nameof(VaultTransitOptions.MaxQueueLength)] = SettingsNode.Integer,
        [nameof(VaultTransitOptions.Keys)] = SettingsNode.Many(SettingsNode.Section(new()
        {
            [nameof(VaultTransitKeyOptions.KeyId)] = SettingsNode.Text,
            [nameof(VaultTransitKeyOptions.TransitKeyName)] = SettingsNode.Text,
            [nameof(VaultTransitKeyOptions.ContextBinding)] = SettingsNode.Boolean,
        })),
    });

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
            "LKS5401: Address must be an absolute address without a path, query or credentials.");
        Check(
            options.Address is not { IsAbsoluteUri: true } address
            || address.Scheme == Uri.UriSchemeHttps
            || (address.Scheme == Uri.UriSchemeHttp && options.AllowInsecureHttp),
            "LKS5402: HTTPS is required. HTTP is allowed only with AllowInsecureHttp.");
        Check(MountPattern().IsMatch(options.Mount ?? ""), "LKS5403: Mount contains invalid characters.");
        Check(
            options.Namespace is null || MountPattern().IsMatch(options.Namespace.TrimEnd('/')),
            "LKS5404: Namespace contains invalid characters.");
        Check(!string.IsNullOrWhiteSpace(options.TokenFile), "LKS5405: TokenFile is not set.");
        Check(
            options.CaCertificateFile is null || IsCaCertificateValid(options.CaCertificateFile),
            "LKS5406: CaCertificateFile was not found or contains no PEM certificates.");
        Check(
            options.CertificateRevocationMode is X509RevocationMode.Online or X509RevocationMode.Offline or X509RevocationMode.NoCheck,
            "LKS5416: CertificateRevocationMode is unknown.");
        Check(
            options.ClientCertificateFile is null == options.ClientCertificateKeyFile is null,
            "LKS5417: ClientCertificateFile and ClientCertificateKeyFile must be set together.");
        Check(
            options.ClientCertificateFile is null || options.ClientCertificateKeyFile is null || IsClientCertificateValid(options),
            "LKS5418: ClientCertificateFile and ClientCertificateKeyFile must contain a PEM certificate and its unencrypted key.");
        Check(
            options.ClientCertificateFile is null || !options.AllowInsecureHttp,
            "LKS5419: ClientCertificateFile requires HTTPS and is not compatible with AllowInsecureHttp.");
        Check(
            options.OperationTimeout > TimeSpan.Zero
            && options.OperationTimeout <= TimeSpan.FromMinutes(5)
            && options.TokenRefreshInterval >= TimeSpan.Zero
            && options.TokenRefreshInterval <= TimeSpan.FromHours(1)
            && options.RetryBaseDelay >= TimeSpan.Zero
            && options.RetryBaseDelay <= TimeSpan.FromMinutes(1),
            "LKS5407: OperationTimeout, TokenRefreshInterval or RetryBaseDelay is out of the allowed range.");
        Check(
            options is { MaxRetries: >= 0 and <= 10, MaxConcurrency: > 0, MaxQueueLength: >= 0 },
            "LKS5408: MaxRetries, MaxConcurrency or MaxQueueLength is out of the allowed range.");
        Check(options.Keys.Count > 0, "LKS5409: Keys contains no keys.");

        for (var index = 0; index < options.Keys.Count; index++)
        {
            // A null in a JSON file gets here in spite of the declared type.
            var keyId = options.Keys[index].KeyId ?? "";
            var keyName = options.Keys[index].TransitKeyName ?? "";
            Check(
                KeyIdPattern().IsMatch(Substitute(keyId)) && CountMarkers(keyId) <= 1,
                $"LKS5410: Keys[{index}].KeyId does not match [a-z][a-z0-9-]{{0,62}}.");
            Check(
                KeyNamePattern().IsMatch(Substitute(keyName)) && !keyName.Contains("..", StringComparison.Ordinal),
                $"LKS5411: Keys[{index}].TransitKeyName contains invalid characters.");
            Check(
                CountMarkers(keyId) == CountMarkers(keyName),
                $"LKS5412: Keys[{index}]: {{tenant}} must be in both names or in neither.");

            // Identical names are reported once, by LKS5413.
            for (var other = 0; other < index; other++)
            {
                var otherKeyId = options.Keys[other].KeyId ?? "";
                Check(
                    string.Equals(keyId, otherKeyId, StringComparison.Ordinal) || !TransitKeyMap.Overlaps(keyId, otherKeyId),
                    $"LKS5420: Keys[{other}] and Keys[{index}]: the KeyId templates can match the same name.");
            }
        }

        Check(
            options.Keys.Select(static x => x.KeyId).Distinct(StringComparer.Ordinal).Count() == options.Keys.Count,
            "LKS5413: Keys contains duplicate KeyId values.");
        return errors;
    }

    private static bool IsCaCertificateValid(string file)
    {
        var certificates = new X509Certificate2Collection();
        try
        {
            certificates.ImportFromPemFile(file);
            return certificates.Count > 0;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or CryptographicException or ArgumentException)
        {
            return false;
        }
        finally
        {
            foreach (var certificate in certificates)
            {
                certificate.Dispose();
            }
        }
    }

    private static bool IsClientCertificateValid(VaultTransitOptions options)
    {
        try
        {
            ClientCertificate.LoadIfChanged(options.ClientCertificateFile!, options.ClientCertificateKeyFile!, null)!.Dispose();
            return true;
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException
            or CryptographicException or ArgumentException)
        {
            return false;
        }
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
