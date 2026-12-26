using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>
/// Encrypts and decrypts a small value through the same path as the data: policy, token, permissions, key. For readiness only,
/// see docs/operations/health.md.
/// </summary>
/// <remarks>
/// Register it as a singleton. All probes share one run and its result, so the number of probes does not change the load on
/// the KMS. A probe that disconnects does not cancel the run.
/// </remarks>
internal sealed class KmsHealthCheck(
    IEnvelopeEncryptor encryptor, IOptions<KmsHealthOptions> options, TimeProvider time) : IHealthCheck
{
    /// <summary>Any constant tenant and resource: the values are never stored.</summary>
    private static readonly Guid Tenant = new("6b657973-6869-6674-0000-6865616c7468");

    private static readonly byte[] Sample = "health"u8.ToArray();

    private readonly KmsHealthOptions _options = options.Value;
    private readonly Lock _gate = new();
    private Task<HealthCheckResult>? _run;
    private long _startedAt;

    public Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        Task<HealthCheckResult> run;
        lock (_gate)
        {
            if (_run is null || (_run.IsCompleted && time.GetElapsedTime(_startedAt) >= _options.CacheDuration))
            {
                _startedAt = time.GetTimestamp();
                _run = Task.Run(() => RunAsync(context.Registration.FailureStatus), CancellationToken.None);
            }

            run = _run;
        }

        return run.WaitAsync(cancellationToken);
    }

    private async Task<HealthCheckResult> RunAsync(HealthStatus failureStatus)
    {
        using var timeout = new CancellationTokenSource(_options.Timeout, time);
        try
        {
            foreach (var purpose in _options.Purposes)
            {
                var context = EncryptionContext.Create(Tenant, purpose, "health");
                var envelope = await encryptor.EncryptAsync(Sample, context, timeout.Token);
                using var _ = await encryptor.DecryptAsync(envelope, context, timeout.Token);
            }

            return HealthCheckResult.Healthy();
        }
        catch (Exception error) when (error is KeyshiftException or OperationCanceledException)
        {
            // The exception goes to the log of the health check service. The response has only the status.
            return new HealthCheckResult(failureStatus, "The KMS is not usable.", error);
        }
    }
}

internal sealed class KmsHealthOptions
{
    /// <summary>
    /// Purposes to check, each with a policy of its own. Only the write route of a policy is checked, so its write route must be
    /// the same as in the policy of the data.
    /// </summary>
    public IList<string> Purposes { get; } = [];

    /// <summary>How long a result is reused, a failure as well.</summary>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>Time for all calls of one run. Shorter than the timeout of the probe.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(3);
}
