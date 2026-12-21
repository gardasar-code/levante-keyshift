using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;

namespace Levante.Keyshift.Vault;

/// <summary>
/// HTTP-транспорт одного провайдера: ограничение нагрузки, токен, единственный цикл повторов и перевод ошибок.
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

    /// <summary>Выполняет операцию Transit и возвращает тело успешного ответа.</summary>
    /// <param name="operation">encrypt, decrypt или rewrap.</param>
    /// <param name="keyName">Имя ключа из настроек.</param>
    /// <param name="request">Тело запроса. Принадлежит вызывающему коду.</param>
    /// <param name="cancellationToken">Отмена вызывающего кода.</param>
    /// <exception cref="KeyshiftException">Сервер отказал, недоступен или очередь заполнена.</exception>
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
                KeyshiftErrorCode.ProviderTimeout, "KMS не ответил за отведённое время.", isTransient: true, exception);
        }
    }

    public void Dispose()
    {
        _http.Dispose();
        _bulkhead.Dispose();
    }

    private static SocketsHttpHandler CreateHandler(VaultTransitOptions options)
    {
        var handler = new SocketsHttpHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
            MaxConnectionsPerServer = options.MaxConcurrency,

            // Без распространителя HttpClient не создаёт активность с адресом запроса, а в нём есть имя ключа.
            ActivityHeadersPropagator = null,
        };
        if (options.CaCertificateFile is { } file)
        {
            var policy = new X509ChainPolicy
            {
                TrustMode = X509ChainTrustMode.CustomRootTrust,
                RevocationMode = X509RevocationMode.NoCheck,
            };
            policy.CustomTrustStore.ImportFromPemFile(file);
            handler.SslOptions = new SslClientAuthenticationOptions { CertificateChainPolicy = policy };
        }

        return handler;
    }

    private static bool IsRetryable(HttpStatusCode status) => status is HttpStatusCode.TooManyRequests
        or HttpStatusCode.BadGateway or HttpStatusCode.ServiceUnavailable or HttpStatusCode.GatewayTimeout;

    /// <summary>400 не уточняется: сервер одинаково отвечает на отзыв версии, подмену и чужой контекст.</summary>
    private static KeyProviderException CreateFailure(HttpStatusCode status) => (int)status switch
    {
        403 or 404 => new KeyProviderException(KeyshiftErrorCode.KeyUnavailable, "ключ недоступен."),
        429 or >= 500 => new KeyProviderException(
            KeyshiftErrorCode.ProviderUnavailable, "KMS временно недоступен.", isTransient: true),
        _ => new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "KMS отклонил запрос."),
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
                // С тем же токеном запрос не повторяется: ответ был бы прежним.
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
#pragma warning disable CA5394 // Jitter распределяет нагрузку и не связан с криптографией.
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
                    KeyshiftErrorCode.ProviderUnavailable, "не удалось выполнить запрос к KMS.", isTransient: true, exception),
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
            throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "ответ KMS слишком велик.");
        }

        // Лишний байт показывает, что тело длиннее допустимого.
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
                    : throw new KeyProviderException(KeyshiftErrorCode.ProviderRejected, "ответ KMS слишком велик.");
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
