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
    /// <summary>Cancellation of the request that opens a connection. Read only when TLS is not the platform's.</summary>
    public static readonly HttpRequestOptionsKey<CancellationToken> RequestCancellation = new("keyshift.cancellation");

    private const string ReloadKind = "client_certificate";

    /// <summary>The handler accepts no shorter one.</summary>
    private static readonly TimeSpan MinPingInterval = TimeSpan.FromSeconds(1);

    /// <summary>
    /// When a request ends, .NET gives its unfinished connection this much more time, unless ConnectTimeout is shorter.
    /// </summary>
    private static readonly TimeSpan PlatformConnectionGrace = TimeSpan.FromSeconds(5);

    private readonly Lock _gate = new();
    private readonly VaultTransitOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly VaultTelemetry _telemetry;
    private readonly X509ChainPolicy _serverPolicy;
    private readonly ITlsConnector? _connector;
    private Connections _current;
    private long _checkedAt;
    private bool _isDisposed;

    public TransitTransport(
        VaultTransitOptions options, VaultTelemetry telemetry, TimeProvider timeProvider, ITlsConnector? connector)
    {
        _options = options;
        _connector = connector;
        _telemetry = telemetry;
        _timeProvider = timeProvider;
        _checkedAt = timeProvider.GetTimestamp();
        _serverPolicy = CreateServerPolicy(options);
        _current = CreateConnections(LoadCertificate(null));
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (!_isDisposed)
            {
                _isDisposed = true;
                _current.Dispose();
            }
        }
    }

    /// <summary>Returns the current connections. The caller disposes the result after reading the response.</summary>
    /// <remarks>Replaced connections are closed only after the requests that use them have finished.</remarks>
    /// <exception cref="ObjectDisposedException">The provider is disposed.</exception>
    public Connections Acquire()
    {
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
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
                _current = CreateConnections(certificate);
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

    private Connections CreateConnections(ClientCertificate? certificate)
    {
        var tls = new SslClientAuthenticationOptions
        {
            CertificateChainPolicy = _serverPolicy,
            ClientCertificateContext = certificate?.Context,
        };
        return new Connections(CreateHandler(tls), certificate);
    }

    private SocketsHttpHandler CreateHandler(SslClientAuthenticationOptions tls)
    {
        var pingInterval = _options.OperationTimeout > MinPingInterval ? _options.OperationTimeout : MinPingInterval;
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            MaxConnectionsPerServer = _options.MaxConcurrency,

            // Without a limit, a handshake that is never answered holds all requests: they wait for one shared connection.
            ConnectTimeout = GetConnectTimeout(_options.OperationTimeout),

            // All requests share one HTTP/2 connection. A timeout does not close it, so only a ping finds out that nothing
            // passes through it any more.
            KeepAlivePingDelay = pingInterval,
            KeepAlivePingTimeout = pingInterval,

            // Without a propagator, HttpClient creates no activity with the request URL, which holds the key name.
            ActivityHeadersPropagator = null,
        };
        if (_connector is null)
        {
            handler.SslOptions = tls;
            return handler;
        }

        // The handler sees an http address here, so a proxy would receive the request in plaintext.
        handler.UseProxy = false;
        handler.ConnectCallback = (context, cancellationToken) =>
            ConnectAsync(_connector, tls, context.InitialRequestMessage, cancellationToken);
        return handler;
    }

    /// <summary>
    /// The connection has to end before the operation, or .NET prolongs it. A fixed limit below the grace period would not do: a
    /// slow CRL or OCSP response is a part of the handshake, and a longer OperationTimeout leaves time for it.
    /// </summary>
    private static TimeSpan GetConnectTimeout(TimeSpan operationTimeout) =>
        operationTimeout < PlatformConnectionGrace ? operationTimeout : operationTimeout - TimeSpan.FromMilliseconds(100);

    /// <summary>Always connects to the address from the options, whatever address the handler asks for.</summary>
    private async ValueTask<Stream> ConnectAsync(
        ITlsConnector connector,
        SslClientAuthenticationOptions tls,
        HttpRequestMessage request,
        CancellationToken cancellationToken)
    {
        // The handler lets a connection attempt outlive its request. Here the socket closes together with the request.
        request.Options.TryGetValue(RequestCancellation, out var requestCancellation);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, requestCancellation);
        var address = _options.Address!;
        try
        {
            var connection = await connector.ConnectAsync(address.IdnHost, address.Port, tls, linked.Token).ConfigureAwait(false);
            _telemetry.RecordTlsGroup(connection.Group);
            return connection.Stream;
        }
        catch (OperationCanceledException)
        {
            // The handler sees a timeout only in its own token. With the linked one it reports a connection failure, which is retried.
            cancellationToken.ThrowIfCancellationRequested();
            throw;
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
    public sealed class Connections(SocketsHttpHandler handler, ClientCertificate? certificate) : IDisposable
    {
        private int _leases = 1;

        public ClientCertificate? Certificate => certificate;

        /// <summary>For tests of the limits: the pool does not show them from outside.</summary>
        internal SocketsHttpHandler Handler => handler;

        public HttpMessageInvoker Http { get; } = new(handler);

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
    }
}
