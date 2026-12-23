using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Vault;

/// <summary>
/// Connections to the server. They are replaced as a whole when the client certificate files change: the handler reads its
/// TLS settings only once. Files are checked once per <see cref="VaultTransitOptions.TokenRefreshInterval"/>.
/// </summary>
internal sealed class TransitTransport : IDisposable
{
    private const string ReloadKind = "client_certificate";

    private readonly Lock _gate = new();
    private readonly VaultTransitOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly VaultTelemetry _telemetry;
    private readonly X509ChainPolicy _serverPolicy;
    private Connections _current;
    private long _checkedAt;

    public TransitTransport(VaultTransitOptions options, VaultTelemetry telemetry, TimeProvider timeProvider)
    {
        _options = options;
        _telemetry = telemetry;
        _timeProvider = timeProvider;
        _checkedAt = timeProvider.GetTimestamp();
        _serverPolicy = CreateServerPolicy(options);
        _current = new Connections(options, _serverPolicy, LoadCertificate(null));
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _current.Dispose();
        }
    }

    /// <summary>Returns the current connections. The caller disposes the result after reading the response.</summary>
    /// <remarks>Replaced connections are closed only after the requests that use them have finished.</remarks>
    public Connections Acquire()
    {
        lock (_gate)
        {
            if (_options.ClientCertificateFile is not null
                && _timeProvider.GetElapsedTime(_checkedAt) >= _options.TokenRefreshInterval)
            {
                _checkedAt = _timeProvider.GetTimestamp();
                Refresh();
            }

            return _current.AddLease();
        }
    }

    private void Refresh()
    {
        try
        {
            if (LoadCertificate(_current.Certificate) is { } certificate)
            {
                var previous = _current;
                _current = new Connections(_options, _serverPolicy, certificate);
                previous.Dispose();
                _telemetry.RecordReload(ReloadKind, isApplied: true);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException or CryptographicException)
        {
            // The two files are not replaced at the same moment. The previous pair works until the next check.
            // A pair that stays broken is loaded again and counted on every check.
            _telemetry.RecordReload(ReloadKind, isApplied: false);
        }
    }

    private ClientCertificate? LoadCertificate(ClientCertificate? current) => _options.ClientCertificateFile is { } file
        ? ClientCertificate.LoadIfChanged(file, _options.ClientCertificateKeyFile!, current)
        : null;

    private static X509ChainPolicy CreateServerPolicy(VaultTransitOptions options)
    {
        var policy = new X509ChainPolicy
        {
            RevocationMode = options.CertificateRevocationMode,
            RevocationFlag = X509RevocationFlag.ExcludeRoot,

            // The handshake does not observe cancellation while it waits for a CRL or OCSP response.
            UrlRetrievalTimeout = options.OperationTimeout,

            // The issuer address comes from a certificate that is not trusted yet: whoever intercepts the connection
            // would choose where this host sends a request.
            DisableCertificateDownloads = true,
        };
        if (options.CaCertificateFile is { } file)
        {
            policy.TrustMode = X509ChainTrustMode.CustomRootTrust;
            policy.CustomTrustStore.ImportFromPemFile(file);
        }

        return policy;
    }

    /// <summary>HTTP handler with its certificate. The owner holds one lease, each request holds one more.</summary>
    public sealed class Connections(VaultTransitOptions options, X509ChainPolicy serverPolicy, ClientCertificate? certificate)
        : IDisposable
    {
        private int _leases = 1;

        public ClientCertificate? Certificate => certificate;

        public HttpMessageInvoker Http { get; } = new(CreateHandler(options, serverPolicy, certificate));

        public Connections AddLease()
        {
            Interlocked.Increment(ref _leases);
            return this;
        }

        /// <summary>Returns the lease. The last one closes the connections.</summary>
        public void Dispose()
        {
            if (Interlocked.Decrement(ref _leases) == 0)
            {
                Http.Dispose();
                certificate?.Dispose();
            }
        }

        private static SocketsHttpHandler CreateHandler(
            VaultTransitOptions options, X509ChainPolicy serverPolicy, ClientCertificate? certificate)
        {
            return new SocketsHttpHandler
            {
                AllowAutoRedirect = false,
                UseCookies = false,
                PooledConnectionLifetime = TimeSpan.FromMinutes(5),
                MaxConnectionsPerServer = options.MaxConcurrency,

                // Without a propagator, HttpClient creates no activity with the request URL, which holds the key name.
                ActivityHeadersPropagator = null,
                SslOptions = new SslClientAuthenticationOptions
                {
                    CertificateChainPolicy = serverPolicy,
                    ClientCertificateContext = certificate?.Context,
                },
            };
        }
    }
}
