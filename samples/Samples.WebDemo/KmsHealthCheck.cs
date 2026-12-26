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

    private readonly KmsHealthOptions _options = options.Value.Purposes.Count > 0
        ? options.Value
        : throw new InvalidOperationException("KmsHealth: Purposes is empty, so the check would be green without the KMS.");
    private readonly Lock _gate = new();
    private Task<Run>? _run;
    private long _startedAt;
    private long? _succeededAt;

    public async Task<HealthCheckResult> CheckHealthAsync(
        HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        Task<Run> run;
        lock (_gate)
        {
            if (_run is null || (_run.IsCompleted && time.GetElapsedTime(_startedAt) >= GetLifetime(_run)))
            {
                _startedAt = time.GetTimestamp();
                _run = Task.Run(() => RunAsync(context.Registration.FailureStatus), CancellationToken.None);
            }

            run = _run;
        }

        return (await run.WaitAsync(cancellationToken)).Result;
    }

    private TimeSpan GetLifetime(Task<Run> run) =>
        run.IsCompletedSuccessfully && run.Result.IsProven ? _options.CacheDuration : _options.FailureCacheDuration;

    private async Task<Run> RunAsync(HealthStatus failureStatus)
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

            _succeededAt = time.GetTimestamp();
            return new Run(HealthCheckResult.Healthy(), IsProven: true);
        }
        catch (KeyshiftOverloadedException) when (
            _succeededAt is { } succeededAt && time.GetElapsedTime(succeededAt) < _options.OverloadTolerance)
        {
            // The queue of this instance is full, the KMS was not asked. After a short peak of load leaving would only overload the
            // other instances. But a KMS that hangs fills the queue as well, so this does not last.
            return new Run(HealthCheckResult.Healthy("Not checked: the local queue of KMS calls is full."), IsProven: false);
        }
        catch (Exception error) when (error is KeyshiftException or OperationCanceledException)
        {
            // The exception goes to the log of the health check service. The response has only the status.
            _succeededAt = null;
            return new Run(new HealthCheckResult(failureStatus, "The KMS is not usable.", error), IsProven: false);
        }
    }

    /// <param name="Result">Answer to the probes.</param>
    /// <param name="IsProven">The KMS has answered in this run.</param>
    private sealed record Run(HealthCheckResult Result, bool IsProven);
}

internal sealed class KmsHealthOptions
{
    /// <summary>
    /// Purposes to check, each with a policy of its own. Only the write route of a policy is checked, so its write route must be
    /// the same as in the policy of the data.
    /// </summary>
    public IList<string> Purposes { get; } = [];

    /// <summary>How long a success is reused.</summary>
    public TimeSpan CacheDuration { get; set; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// How long a failure is reused. Shorter than the period of the probe, otherwise the probe counts one failure several times.
    /// </summary>
    public TimeSpan FailureCacheDuration { get; set; } = TimeSpan.FromSeconds(5);

    /// <summary>
    /// How long after the last success a full local queue is taken for a peak of load and not for a KMS that hangs. Longer than
    /// <see cref="CacheDuration"/>.
    /// </summary>
    public TimeSpan OverloadTolerance { get; set; } = TimeSpan.FromMinutes(1);

    /// <summary>Time for all calls of one run. Shorter than the timeout of the probe.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(3);
}
