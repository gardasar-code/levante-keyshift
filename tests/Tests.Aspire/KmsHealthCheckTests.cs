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

    [Theory]
    [InlineData(false, HealthStatus.Unhealthy, 5)]
    [InlineData(true, HealthStatus.Healthy, 30)]
    public async Task Should_Call_Kms_Once_When_Probes_Are_More_Frequent_Than_Cache(
        bool isUsable, HealthStatus expected, int cacheSeconds)
    {
        var check = Create();
        if (isUsable)
        {
            _encryptor.Succeed();
        }
        else
        {
            _encryptor.Fail();
        }

        var results = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => check.CheckHealthAsync(Context, Ct)));
        _time.Advance(TimeSpan.FromSeconds(cacheSeconds - 1));
        await check.CheckHealthAsync(Context, Ct);
        Assert.Equal(1, _encryptor.Calls);
        Assert.All(results, x => Assert.Equal(expected, x.Status));

        _time.Advance(TimeSpan.FromSeconds(1));
        await check.CheckHealthAsync(Context, Ct);
        Assert.Equal(2, _encryptor.Calls);
    }

    /// <summary>A peak of load and a KMS that hangs look the same at first: the local queue is full.</summary>
    [Fact]
    public async Task Should_Become_Unhealthy_When_Queue_Stays_Full()
    {
        var check = Create();
        _encryptor.Succeed();
        await check.CheckHealthAsync(Context, Ct);
        _encryptor.Fail(KeyshiftErrorCode.Overloaded);

        _time.Advance(TimeSpan.FromSeconds(30));
        Assert.Equal(HealthStatus.Healthy, (await check.CheckHealthAsync(Context, Ct)).Status);
        _time.Advance(TimeSpan.FromSeconds(29));
        Assert.Equal(HealthStatus.Healthy, (await check.CheckHealthAsync(Context, Ct)).Status);
        Assert.Equal(3, _encryptor.Calls);

        _time.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(HealthStatus.Unhealthy, (await check.CheckHealthAsync(Context, Ct)).Status);

        _encryptor.Succeed();
        _time.Advance(TimeSpan.FromSeconds(5));
        Assert.Equal(HealthStatus.Healthy, (await check.CheckHealthAsync(Context, Ct)).Status);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task Should_Be_Unhealthy_When_Queue_Is_Full_And_Last_Run_Did_Not_Succeed(bool isAfterFailure)
    {
        var check = Create();
        if (isAfterFailure)
        {
            _encryptor.Succeed();
            await check.CheckHealthAsync(Context, Ct);
            _time.Advance(TimeSpan.FromSeconds(30));
            _encryptor.Fail();
            await check.CheckHealthAsync(Context, Ct);
            _time.Advance(TimeSpan.FromSeconds(5));
        }

        _encryptor.Fail(KeyshiftErrorCode.Overloaded);

        Assert.Equal(HealthStatus.Unhealthy, (await check.CheckHealthAsync(Context, Ct)).Status);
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

    [Fact]
    public void Should_Refuse_To_Work_When_There_Is_Nothing_To_Check() => Assert.Throws<InvalidOperationException>(
        () => new KmsHealthCheck(_encryptor, Options.Create(new KmsHealthOptions()), _time));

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
            OverloadTolerance = TimeSpan.FromMinutes(1),
            Timeout = TimeSpan.FromSeconds(3),
        }),
        _time);

    /// <summary>Every call waits until the test gives an answer or the token is canceled. The answer stays until the next one.</summary>
    private sealed class WaitingEncryptor : IEnvelopeEncryptor
    {
        private TaskCompletionSource<byte[]> _answer = NewAnswer();
        private readonly TaskCompletionSource _started = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _calls;

        public int Calls => _calls;

        public Task Started => _started.Task;

        public void Fail(KeyshiftErrorCode code = KeyshiftErrorCode.KeyUnavailable) => Next().SetException(
            code == KeyshiftErrorCode.Overloaded
                ? new KeyshiftOverloadedException("Test.")
                : new KeyProviderException(code, "Test."));

        public void Succeed() => Next().SetResult([1]);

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
            Task.FromResult(SensitiveBuffer.CopyFrom(envelope.Span));

        public int GetMaxEnvelopeSize(int plaintextLength) => throw new NotSupportedException();

        private static TaskCompletionSource<byte[]> NewAnswer() => new(TaskCreationOptions.RunContinuationsAsynchronously);

        private TaskCompletionSource<byte[]> Next() => _answer.Task.IsCompleted ? _answer = NewAnswer() : _answer;
    }
}
