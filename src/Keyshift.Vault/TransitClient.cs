using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Vault;

/// <summary>
/// HTTP transport of a single provider: load limiting, token, a single retry loop and error translation.
/// </summary>
internal sealed class TransitClient : IDisposable
{
    private const int MaxResponseSize = 64 * 1024;

    private static readonly MediaTypeHeaderValue Json = new("application/json");

    private readonly VaultTransitOptions _options;
    private readonly HttpMessageInvoker _http;
    private readonly TokenFileSource _tokens;
    private readonly Bulkhead _bulkhead;
    private readonly VaultTelemetry _telemetry;
    private readonly TimeProvider _timeProvider;
    private readonly string _baseUrl;

    public TransitClient(VaultTransitOptions options, VaultTelemetry telemetry, TimeProvider timeProvider)
    {
        _options = options;
        _telemetry = telemetry;
        _timeProvider = timeProvider;
        _tokens = new TokenFileSource(options.TokenFile, options.TokenRefreshInterval, timeProvider);
        _bulkhead = new Bulkhead(options.MaxConcurrency, options.MaxQueueLength);
        _baseUrl = $"{options.Address!.GetLeftPart(UriPartial.Authority)}/v1/{options.Mount}/";
        _http = new HttpMessageInvoker(CreateHandler(options));
    }

    /// <summary>Executes a Transit operation and returns the body of a successful response.</summary>
    /// <param name="operation">encrypt, decrypt or rewrap.</param>
    /// <param name="keyName">Key name from the options.</param>
    /// <param name="request">Request body. Owned by the caller.</param>
    /// <param name="cancellationToken">Cancellation by the caller.</param>
    /// <exception cref="KeyshiftException">The server refused or is unavailable, or the queue is full.</exception>
    public async Task<SensitiveBytes> SendAsync(
        string operation, string keyName, SensitiveBytes request, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var startedAt = _timeProvider.GetTimestamp();
        using var deadline = new CancellationTokenSource(_options.OperationTimeout, _timeProvider);
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, deadline.Token);
        try
        {
            await EnterAsync(linked.Token).ConfigureAwait(false);
            try
            {
                return await SendWithRetriesAsync(operation, keyName, request, startedAt, linked.Token).ConfigureAwait(false);
            }
            finally
            {
                _bulkhead.Exit();
            }
        }
        catch (OperationCanceledException exception) when (!cancellationToken.IsCancellationRequested)
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderTimeout, "the KMS did not respond within the allotted time.", isTransient: true, exception);
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _bulkhead.Dispose();
    }

    private static SocketsHttpHandler CreateHandler(VaultTransitOptions options)
    {
        return new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            MaxConnectionsPerServer = options.MaxConcurrency,

            // Without a propagator, HttpClient creates no activity with the request URL, which holds the key name.
            ActivityHeadersPropagator = null,
            SslOptions = new SslClientAuthenticationOptions { CertificateChainPolicy = CreateChainPolicy(options) },
        };
    }

    private static X509ChainPolicy CreateChainPolicy(VaultTransitOptions options)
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

    private static bool IsRetryable(HttpStatusCode status) => status is HttpStatusCode.TooManyRequests
        or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    /// <summary>400 is not refined: the server answers a revoked version, tampering and a foreign context alike.</summary>
    private static KeyProviderException CreateFailure(HttpStatusCode status) => (int)status switch
    {
        403 or 404 => new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "the key is unavailable."),
        429 or >= 500 => new KeyProviderException(
            KeyshiftErrorCode.ProviderUnavailable, "the KMS is temporarily unavailable.", isTransient: true),
        _ => new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "the KMS rejected the request."),
    };

    private async Task EnterAsync(CancellationToken cancellationToken)
    {
        try
        {
            await _bulkhead.EnterAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (KeyshiftOverloadedException)
        {
            _telemetry.RecordOverload();
            throw;
        }
    }

    private async Task<SensitiveBytes> SendWithRetriesAsync(
        string operation, string keyName, SensitiveBytes request, long startedAt, CancellationToken cancellationToken)
    {
        var isTokenRefreshed = false;
        for (var retry = 0; ; retry++)
        {
            var token = _tokens.GetToken();
            var attempt = await SendOnceAsync(operation, keyName, request, token, cancellationToken).ConfigureAwait(false);
            if (attempt.Body is not null)
            {
                return attempt.Body;
            }

            if (attempt.Status == HttpStatusCode.Forbidden && !isTokenRefreshed)
            {
                // The request is not retried with the same token: the response would be the same.
                isTokenRefreshed = true;
                if (_tokens.TryRefresh(token))
                {
                    retry--;
                    continue;
                }
            }

            if (!attempt.IsRetryable || retry >= _options.MaxRetries)
            {
                throw attempt.Failure!;
            }

            var delay = GetDelay(retry, attempt.RetryAfter);
            if (_timeProvider.GetElapsedTime(startedAt) + delay >= _options.OperationTimeout)
            {
                throw attempt.Failure!;
            }

            _telemetry.RecordRetry(operation);
            await Task.Delay(delay, _timeProvider, cancellationToken).ConfigureAwait(false);
        }
    }

    private TimeSpan GetDelay(int retry, TimeSpan? retryAfter)
    {
#pragma warning disable CA5394 // Jitter spreads the load and is unrelated to cryptography.
        var delay = _options.RetryBaseDelay * Math.Pow(2, retry) * Random.Shared.NextDouble();
#pragma warning restore CA5394
        return retryAfter > delay ? retryAfter.Value : delay;
    }

    private async Task<Attempt> SendOnceAsync(
        string operation, string keyName, SensitiveBytes request, string token, CancellationToken cancellationToken)
    {
        var startedAt = _timeProvider.GetTimestamp();
        var status = "canceled";
        try
        {
            using var message = CreateMessage(operation, keyName, request, token);
            using var response = await _http.SendAsync(message, cancellationToken).ConfigureAwait(false);
            status = ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
            if (response.StatusCode == HttpStatusCode.OK)
            {
                return new Attempt(Body: await ReadBodyAsync(response.Content, cancellationToken).ConfigureAwait(false));
            }

            return new Attempt(
                Failure: CreateFailure(response.StatusCode),
                Status: response.StatusCode,
                IsRetryable: IsRetryable(response.StatusCode),
                RetryAfter: response.Headers.RetryAfter?.Delta);
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            status = "connection_error";
            var error = (exception as HttpRequestException)?.HttpRequestError;
            return new Attempt(
                Failure: new KeyProviderException(
                    KeyshiftErrorCode.ProviderUnavailable, "the request to the KMS failed.", isTransient: true, exception),
                IsRetryable: error is HttpRequestError.ConnectionError or HttpRequestError.ResponseEnded);
        }
        finally
        {
            _telemetry.RecordRequest(operation, status, _timeProvider.GetElapsedTime(startedAt));
        }
    }

    private HttpRequestMessage CreateMessage(string operation, string keyName, SensitiveBytes request, string token)
    {
        var message = new HttpRequestMessage(HttpMethod.Post, new Uri($"{_baseUrl}{operation}/{keyName}"))
        {
            Content = new ByteArrayContent(request.Buffer, 0, request.Length),
            VersionPolicy = HttpVersionPolicy.RequestVersionOrHigher,
        };
        message.Content.Headers.ContentType = Json;
        message.Headers.TryAddWithoutValidation("X-Vault-Token", token);
        message.Headers.TryAddWithoutValidation("X-Vault-Request", "true");
        if (_options.Namespace is { } value)
        {
            message.Headers.TryAddWithoutValidation("X-Vault-Namespace", value);
        }

        return message;
    }

    private static async Task<SensitiveBytes> ReadBodyAsync(HttpContent content, CancellationToken cancellationToken)
    {
        var declared = content.Headers.ContentLength;
        if (declared > MaxResponseSize)
        {
            throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "the KMS response is too large.");
        }

        // The extra byte shows that the body is longer than allowed.
        var buffer = new byte[(int)(declared ?? MaxResponseSize) + 1];
        try
        {
            var stream = await content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
            await using (stream.ConfigureAwait(false))
            {
                var length = await stream.ReadAtLeastAsync(
                    buffer, buffer.Length, throwOnEndOfStream: false, cancellationToken).ConfigureAwait(false);
                return length < buffer.Length
                    ? new SensitiveBytes(buffer, length)
                    : throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "the KMS response is too large.");
            }
        }
        catch
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(buffer);
            throw;
        }
    }

    private readonly record struct Attempt(
        SensitiveBytes? Body = null,
        KeyProviderException? Failure = null,
        HttpStatusCode Status = default,
        bool IsRetryable = false,
        TimeSpan? RetryAfter = null);
}
