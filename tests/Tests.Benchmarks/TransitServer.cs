using System.Diagnostics;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Benchmarks;

/// <summary>Transit server of the stand and the files needed to reach it.</summary>
/// <param name="Address">Server address.</param>
/// <param name="TokenFile">Application token file.</param>
/// <param name="CaCertificateFile">CA of the stand, for an <c>https</c> address.</param>
internal sealed record TransitServer(Uri Address, string TokenFile, string? CaCertificateFile)
{
    public const string KeyId = "profile-key";
    public const string KeyName = "profile";

    public void Configure(VaultTransitOptions options)
    {
        options.Address = Address;
        options.AllowInsecureHttp = Address.IsLoopback && Address.Scheme == Uri.UriSchemeHttp;
        options.TokenFile = TokenFile;
        options.CaCertificateFile = CaCertificateFile;

        // The temporary stand CA publishes neither CRL nor OCSP.
        options.CertificateRevocationMode = X509RevocationMode.NoCheck;
        options.Keys.Add(new VaultTransitKeyOptions { KeyId = KeyId, TransitKeyName = KeyName });
    }

    /// <summary>Client with the connection settings of the shipped adapter.</summary>
    public HttpMessageInvoker CreateHttp()
    {
        var policy = new X509ChainPolicy { RevocationMode = X509RevocationMode.NoCheck, DisableCertificateDownloads = true };
        if (CaCertificateFile is not null)
        {
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.CustomTrustStore.ImportFromPemFile(CaCertificateFile);
        }

        return new HttpMessageInvoker(new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            MaxConnectionsPerServer = 64,
            ActivityHeadersPropagator = null,
            SslOptions = new SslClientAuthenticationOptions { CertificateChainPolicy = policy },
        });
    }

    /// <summary>Server version, protocol and the round trip of a request that does no cryptography.</summary>
    public async Task<string> DescribeAsync()
    {
        using var http = CreateHttp();
        var roundTrips = new double[100];
        var description = string.Empty;
        for (var i = -20; i < roundTrips.Length; i++)
        {
            using var request = new HttpRequestMessage(HttpMethod.Get, new Uri(Address, "v1/sys/health"))
            {
                VersionPolicy = HttpVersionPolicy.RequestVersionOrHigher,
            };
            var startedAt = Stopwatch.GetTimestamp();
            using var response = await http.SendAsync(request, CancellationToken.None);
            var body = await response.Content.ReadAsByteArrayAsync();
            if (i >= 0)
            {
                roundTrips[i] = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            }

            using var health = JsonDocument.Parse(body);
            description = $"{health.RootElement.GetProperty("version").GetString()}, {Address.Scheme}, HTTP/{response.Version}";
        }

        Array.Sort(roundTrips);
        return string.Create(
            System.Globalization.CultureInfo.InvariantCulture, $"{description}, round trip {roundTrips[50]:F2} ms (median)");
    }
}
