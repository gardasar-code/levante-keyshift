using System.Globalization;
using Microsoft.AspNetCore.Diagnostics;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>Turns every SDK failure into a response that does not tell the reason (threat I7 of the threat model).</summary>
/// <remarks>
/// A client learns only whether to retry. In particular <see cref="KeyshiftErrorCode.AuthenticationFailed"/> is neither 401 nor
/// 404: it means a damaged or moved record, not a wrong user, so it looks like any other internal error. The reason is in the
/// log, and the trace id of the response leads to it.
/// </remarks>
internal sealed partial class KeyshiftExceptionHandler(ILogger<KeyshiftExceptionHandler> logger) : IExceptionHandler
{
    private const int RetryAfterSeconds = 5;

    public async ValueTask<bool> TryHandleAsync(
        HttpContext httpContext, Exception exception, CancellationToken cancellationToken)
    {
        if (exception is not KeyshiftException error)
        {
            return false;
        }

        // The middleware has cleared the route of the request, the original is in the feature. The route accepts only a GUID, so
        // the id cannot bring foreign text into the log.
        var id = httpContext.Features.Get<IExceptionHandlerFeature>()?.RouteValues?["id"];
        LogFailed(logger, httpContext.Request.Method, id, error.Code, error);
        if (error.IsTransient)
        {
            httpContext.Response.Headers.RetryAfter = RetryAfterSeconds.ToString(CultureInfo.InvariantCulture);
        }

        await Results
            .Problem(statusCode: error.IsTransient
                ? StatusCodes.Status503ServiceUnavailable
                : StatusCodes.Status500InternalServerError)
            .ExecuteAsync(httpContext);
        return true;
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "{Method} of profile {Id} failed: {Code}.")]
    private static partial void LogFailed(
        ILogger logger, string method, object? id, KeyshiftErrorCode code, Exception exception);
}
