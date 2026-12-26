using System.Buffers;
using Levante.Keyshift.Samples.WebDemo;
using Microsoft.Extensions.Diagnostics.HealthChecks;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Time.Testing;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Load on the KMS and the time limit of the health check, with a clock that the test moves. No servers.</summary>
public sealed class KmsHealthCheckTests
{
    private readonly FakeTimeProvider _time = new();
    private readonly WaitingEncryptor _encryptor = new();

    private static HealthCheckContext Context { get; } = CreateContext(HealthStatus.Unhealthy);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    /// <summary>A full local queue is not a failure, so it also stands here for a successful run.</summary>
    [Theory]
    [InlineData(KeyshiftErrorCode.KeyUnavailable, HealthStatus.Unhealthy, 5)]
    [InlineData(KeyshiftErrorCode.Overloaded, HealthStatus.Healthy, 30)]
    public async Task Should_Call_Kms_Once_When_Probes_Are_More_Frequent_Than_Cache(
        KeyshiftErrorCode code, HealthStatus expected, int cacheSeconds)
    {
        var check = Create();
        _encryptor.Fail(code);

        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => check.CheckHealthAsync(Context, Ct)));
        _time.Advance(TimeSpan.FromSeconds(cacheSeconds - 1));
        await check.CheckHealthAsync(Context, Ct);
        Assert.Equal(1, _encryptor.Calls);
        Assert.All(results, x => Assert.Equal(expected, x.Status));

        _time.Advance(TimeSpan.FromSeconds(1));
        await check.CheckHealthAsync(Context, Ct);
        Assert.Equal(2, _encryptor.Calls);
    }

    [Fact]
    public async Task Should_Keep_One_Run_When_Probes_Disconnect()
    {
        var check = Create();
        using var probe = new CancellationTokenSource();
        var disconnected = check.CheckHealthAsync(Context, probe.Token);
        await _encryptor.Started.WaitAsync(Ct);

        await probe.CancelAsync();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => disconnected);
        var next = check.CheckHealthAsync(Context, Ct);
        _encryptor.Fail();

        Assert.Equal(HealthStatus.Unhealthy, (await next).Status);
        Assert.Equal(1, _encryptor.Calls);
    }

    [Fact]
    public async Task Should_Be_Unhealthy_When_Kms_Does_Not_Answer_In_Time()
    {
        var result = Create().CheckHealthAsync(Context, Ct);
        await _encryptor.Started.WaitAsync(Ct);

        _time.Advance(TimeSpan.FromSeconds(3));

        Assert.Equal(HealthStatus.Unhealthy, (await result).Status);
    }

    [Fact]
    public async Task Should_Report_Registered_Status_When_Kms_Is_Not_Usable()
    {
        _encryptor.Fail();

        var result = await Create().CheckHealthAsync(CreateContext(HealthStatus.Degraded), Ct);

        Assert.Equal(HealthStatus.Degraded, result.Status);
    }

    private static HealthCheckContext CreateContext(HealthStatus failureStatus) => new()
    {
        Registration = new HealthCheckRegistration("kms", static _ => throw new NotSupportedException(), failureStatus, tags: null),
    };

    private KmsHealthCheck Create() => new(
        _encryptor,
        Options.Create(new KmsHealthOptions
        {
            Purposes = { "health.kms" },
            CacheDuration = TimeSpan.FromSeconds(30),
            FailureCacheDuration = TimeSpan.FromSeconds(5),
            Timeout = TimeSpan.FromSeconds(3),
        }),
        _time);

    /// <summary>Every call waits until the test fails it or the token is canceled.</summary>
    private sealed class WaitingEncryptor : IEnvelopeEncryptor
    {
        private readonly TaskCompletionSource<byte[]> _answer = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;

        public int Calls => _calls;

        public Task Started => _started.Task;

        public void Fail(KeyshiftErrorCode code = KeyshiftErrorCode.KeyUnavailable) => _answer.TrySetException(
            code == KeyshiftErrorCode.Overloaded
                ? new KeyshiftOverloadedException("Test.")
                : new KeyProviderException(code, "Test."));

        public Task<byte[]> EncryptAsync(
            ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _calls);
            _started.TrySetResult();
            return _answer.Task.WaitAsync(cancellationToken);
        }

        public Task<int> EncryptAsync(
            ReadOnlyMemory<byte> plaintext,
            EncryptionContext context,
            IBufferWriter<byte> destination,
            CancellationToken cancellationToken = default) => throw new NotSupportedException();

        public Task<SensitiveBuffer> DecryptAsync(
            ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public int GetMaxEnvelopeSize(int plaintextLength) => throw new NotSupportedException();
    }
}
