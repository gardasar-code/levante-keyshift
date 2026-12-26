using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Sockets;

namespace Levante.Keyshift.Vault;

/// <summary>
/// HTTP transport of a single provider: load limiting, token, a single retry loop and error translation.
/// </summary>
internal sealed class TransitClient : IDisposable
{
    private const int MaxResponseSize = 64 * 1024;
    private const int BatchResponseOverhead = 4 * 1024;

    // A result takes about 150 bytes with an AES key in the KMS and about 750 with RSA-4096.
    private const int MaxBatchItemSize = 1024;

    private static readonly MediaTypeHeaderValue Json = new("application/json");

    private readonly VaultTransitOptions _options;
    private readonly TransitTransport _transport;
    private readonly TokenFileSource _tokens;
    private readonly Bulkhead _bulkhead;
    private readonly VaultTelemetry _telemetry;
    private readonly TimeProvider _timeProvider;
    private readonly string _baseUrl;
    private readonly string? _host;

    public TransitClient(
        VaultTransitOptions options, VaultTelemetry telemetry, TimeProvider timeProvider, ITlsConnector? connector = null)
    {
        _options = options;
        _telemetry = telemetry;
        _timeProvider = timeProvider;
        _tokens = new TokenFileSource(options.TokenFile, options.TokenRefreshInterval, timeProvider, telemetry);
        _bulkhead = new Bulkhead(options.MaxConcurrency, options.MaxQueueLength);
        var authority = options.Address!.GetLeftPart(UriPartial.Authority);
        if (connector is not null)
        {
            _host = GetHost(options.Address);
            authority = GetInternalAuthority(options.Address);
        }

        _baseUrl = $"{authority}/v1/{options.Mount}/";
        _transport = new TransitTransport(options, telemetry, timeProvider, connector);
    }

    /// <summary>Executes a Transit operation and returns the body of a successful response.</summary>
    /// <param name="operation">encrypt, decrypt or rewrap.</param>
    /// <param name="keyName">Key name from the options.</param>
    /// <param name="request">Request body. Owned by the caller.</param>
    /// <param name="batchSize">
    /// Number of items in <c>batch_input</c>, or <see langword="null"/>. The server answers 400 when at least one item failed, so
    /// for a batch the body of such a response is returned too.
    /// </param>
    /// <param name="cancellationToken">Cancellation by the caller.</param>
    /// <exception cref="KeyshiftException">The server refused or is unavailable, or the queue is full.</exception>
    public async Task<SensitiveBytes> SendAsync(
        string operation, string keyName, SensitiveBytes request, int? batchSize, CancellationToken cancellationToken)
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
                return await SendWithRetriesAsync(
                    operation, keyName, request, batchSize, startedAt, cancellationToken, linked.Token).ConfigureAwait(false);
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

    public void Dispose() => _transport.Dispose();

    /// <summary>
    /// For an https address the handler adds the platform TLS, so a connector needs an http one. The host does not exist
    /// (RFC 6761, section 6.4): a request that bypassed the connector would have nowhere to go in plaintext.
    /// </summary>
    private static string GetInternalAuthority(Uri address)
    {
        var host = address.HostNameType == UriHostNameType.IPv6 ? "ipv6" : address.IdnHost.TrimEnd('.');
        return $"http://{host}.invalid:{address.Port.ToString(CultureInfo.InvariantCulture)}";
    }

    /// <summary>
    /// Host header of the real address, as the handler writes it itself: ASCII, without the zone of an IPv6 address and without
    /// the default port.
    /// </summary>
    private static string GetHost(Uri address)
    {
        var host = address.HostNameType == UriHostNameType.IPv6 ? address.Host : address.IdnHost;
        return address.IsDefaultPort ? host : string.Create(CultureInfo.InvariantCulture, $"{host}:{address.Port}");
    }

    private static bool IsRetryable(HttpStatusCode status) => status is HttpStatusCode.TooManyRequests
        or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    /// <summary>
    /// A failed TLS handshake, such as a refused server certificate, is not a connection failure: the next attempt would end the same way.
    /// A refusal of the client certificate comes after the handshake in TLS 1.3 and may look like a reset of the connection.
    /// </summary>
    internal static bool IsConnectionFailure(Exception exception)
    {
        var error = exception switch
        {
            HttpRequestException request => request.HttpRequestError,
            HttpIOException response => response.HttpRequestError,
            _ => HttpRequestError.Unknown,
        };

        // The platform has no code for a reset connection.
        return error is HttpRequestError.ConnectionError or HttpRequestError.NameResolutionError or HttpRequestError.ResponseEnded
                or HttpRequestError.HttpProtocolError
            || (exception as IOException ?? exception.InnerException) is IOException { InnerException: SocketException };
    }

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
        string operation,
        string keyName,
        SensitiveBytes request,
        int? batchSize,
        long startedAt,
        CancellationToken callerToken,
        CancellationToken cancellationToken)
    {
        var isTokenRefreshed = false;
        var isRepeated = false;
        for (var retry = 0; ; retry++)
        {
            var token = _tokens.GetToken();
            var attempt = await SendOnceAsync(
                operation, keyName, request, batchSize, token, isRepeated, callerToken, cancellationToken).ConfigureAwait(false);
            isRepeated = true;
            if (attempt.Body is not null)
            {
                VaultTelemetry.RecordResponse(operation, attempt.Body.Span);
                return attempt.Body;
            }

            if (attempt.Status == HttpStatusCode.Forbidden && !isTokenRefreshed)
            {
                // The request is not retried with the same token: the response would be the same.
                isTokenRefreshed = true;
                if (_tokens.TryRefresh(token))
                {
                    _telemetry.RecordRetry(operation, "token_refresh");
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

            _telemetry.RecordRetry(operation, "backoff");
            await Task.Delay(delay, _timeProvider, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>An operation that has already begun ends with a temporary failure: another instance or a restart can repeat it.</summary>
    private TransitTransport.Connections Acquire(bool isRepeated)
    {
        try
        {
            return _transport.Acquire();
        }
        catch (ObjectDisposedException exception) when (isRepeated)
        {
            throw new KeyProviderException(
                KeyshiftErrorCode.ProviderUnavailable, "the provider was disposed before a retry.", isTransient: true, exception);
        }
    }

    private TimeSpan GetDelay(int retry, TimeSpan? retryAfter)
    {
#pragma warning disable CA5394 // Jitter spreads the load and is unrelated to cryptography.
        var delay = _options.RetryBaseDelay * Math.Pow(2, retry) * Random.Shared.NextDouble();
#pragma warning restore CA5394
        return retryAfter > delay ? retryAfter.Value : delay;
    }

    /// <summary>The header holds seconds or a date (RFC 9110, section 10.2.3). A past date means no pause.</summary>
    private TimeSpan? GetRetryAfter(RetryConditionHeaderValue? header)
    {
        if (header?.Date is not { } date)
        {
            return header?.Delta;
        }

        var remaining = date - _timeProvider.GetUtcNow();
        return remaining > TimeSpan.Zero ? remaining : TimeSpan.Zero;
    }

    private async Task<Attempt> SendOnceAsync(
        string operation,
        string keyName,
        SensitiveBytes request,
        int? batchSize,
        string token,
        bool isRepeated,
        CancellationToken callerToken,
        CancellationToken cancellationToken)
    {
        using var connections = Acquire(isRepeated);
        var startedAt = _timeProvider.GetTimestamp();
        string? status = null;
        try
        {
            using var message = CreateMessage(operation, keyName, request, token, cancellationToken);
            using var response = await connections.Http.SendAsync(message, cancellationToken).ConfigureAwait(false);
            status = ((int)response.StatusCode).ToString(CultureInfo.InvariantCulture);
            if (response.StatusCode == HttpStatusCode.OK
                || (batchSize is not null && response.StatusCode == HttpStatusCode.BadRequest))
            {
                var maxSize = batchSize is { } count ? BatchResponseOverhead + (count * MaxBatchItemSize) : MaxResponseSize;
                return new Attempt(Body: await ReadBodyAsync(response.Content, maxSize, cancellationToken).ConfigureAwait(false));
            }

            return new Attempt(
                Failure: CreateFailure(response.StatusCode),
                Status: response.StatusCode,
                IsRetryable: IsRetryable(response.StatusCode),
                RetryAfter: GetRetryAfter(response.Headers.RetryAfter));
        }
        catch (Exception exception) when (exception is HttpRequestException or IOException)
        {
            // A connector closes the connection on cancellation, and the handler may report that first.
            cancellationToken.ThrowIfCancellationRequested();
            status = "connection_error";
            return new Attempt(
                Failure: new KeyProviderException(
                    KeyshiftErrorCode.ProviderUnavailable, "the request to the KMS failed.", isTransient: true, exception),
                IsRetryable: IsConnectionFailure(exception));
        }
        finally
        {
            status ??= callerToken.IsCancellationRequested ? "canceled" : "timeout";
            _telemetry.RecordRequest(operation, status, _timeProvider.GetElapsedTime(startedAt));
        }
    }

    private HttpRequestMessage CreateMessage(
        string operation, string keyName, SensitiveBytes request, string token, CancellationToken cancellationToken)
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

        if (_host is not null)
        {
            message.Headers.Host = _host;
            message.Options.Set(TransitTransport.RequestCancellation, cancellationToken);
        }

        return message;
    }

    /// <summary>Reads the body into a buffer of its own. The buffer is zeroed if the body is not returned.</summary>
    internal static async Task<SensitiveBytes> ReadBodyAsync(HttpContent content, int maxSize, CancellationToken cancellationToken)
    {
        var declared = content.Headers.ContentLength;
        if (declared > maxSize)
        {
            throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "the KMS response is too large.");
        }

        // The extra byte shows that the body is longer than allowed.
        var buffer = new byte[(int)(declared ?? maxSize) + 1];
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
