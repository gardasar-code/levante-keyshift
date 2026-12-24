using System.Globalization;
using System.Threading.Channels;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>The pause the server asks for, in seconds or as a date. The clock is controlled, nothing really waits.</summary>
[Trait("Acceptance", "T08")]
public sealed class RetryAfterTests
{
    private readonly RecordingTimeProvider _time = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(429, false)]
    [InlineData(429, true)]
    [InlineData(503, false)]
    [InlineData(503, true)]
    public async Task Should_Wait_As_Long_As_Server_Asks_When_Header_Is_Set(int status, bool isDate)
    {
        await using var fixture = await StartAsync(status, Header(2, isDate));

        var running = WrapAsync(fixture, Ct);
        await WaitForPauseAsync(TimeSpan.FromSeconds(2));
        Assert.Single(fixture.Server.Requests);
        _time.Advance(TimeSpan.FromSeconds(2));

        await running;
        Assert.Equal(2, fixture.Server.Requests.Count);
    }

    [Theory]
    [InlineData(429, false)]
    [InlineData(429, true)]
    [InlineData(503, false)]
    [InlineData(503, true)]
    public async Task Should_Fail_Without_Waiting_When_Pause_Exceeds_Deadline(int status, bool isDate)
    {
        await using var fixture = await StartAsync(status, Header(60, isDate));

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture, Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
        Assert.Single(fixture.Server.Requests);
    }

    [Theory]
    [InlineData(429, false)]
    [InlineData(429, true)]
    [InlineData(503, false)]
    [InlineData(503, true)]
    public async Task Should_Retry_Without_Pause_When_Date_Is_Past_Or_Header_Is_Absent(int status, bool isDate)
    {
        await using var fixture = await StartAsync(status, isDate ? Header(-60, isDate) : null);

        await WrapAsync(fixture, Ct);

        Assert.Equal(2, fixture.Server.Requests.Count);
    }

    [Theory]
    [InlineData(429, false)]
    [InlineData(429, true)]
    [InlineData(503, false)]
    [InlineData(503, true)]
    public async Task Should_Propagate_Cancellation_When_Caller_Cancels_During_Pause(int status, bool isDate)
    {
        await using var fixture = await StartAsync(status, Header(2, isDate));
        using var source = CancellationTokenSource.CreateLinkedTokenSource(Ct);

        var running = WrapAsync(fixture, source.Token);
        await WaitForPauseAsync(TimeSpan.FromSeconds(2));
        await source.CancelAsync();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => running);
        Assert.Single(fixture.Server.Requests);
    }

    /// <summary>Full jitter: a random pause from zero to <c>RetryBaseDelay * 2^retry</c>.</summary>
    [Fact]
    public async Task Should_Spread_And_Increase_Pauses_When_Server_Does_Not_Set_Them()
    {
        var time = new InstantTimeProvider();
        await using var fixture = await TransitFixture.StartAsync(
            Ct,
            static x => (x.OperationTimeout, x.RetryBaseDelay, x.MaxRetries) = (TimeSpan.FromMinutes(1), TimeSpan.FromSeconds(1), 3),
            x => x.AddSingleton<TimeProvider>(time));
        fixture.Server.Override = static context =>
        {
            context.Response.StatusCode = 503;
            return Task.FromResult(true);
        };

        for (var i = 0; i < 20; i++)
        {
            await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture, Ct));
        }

        // A pause shorter than a millisecond creates no timer.
        Assert.InRange(time.Pauses.Count, 50, 60);
        Assert.All(time.Pauses, static x => Assert.InRange(x, TimeSpan.Zero, TimeSpan.FromSeconds(4)));
        Assert.Contains(time.Pauses, static x => x > TimeSpan.FromSeconds(2));
        Assert.True(time.Pauses.Distinct().Count() > 30);
    }

    private static async Task WrapAsync(TransitFixture fixture, CancellationToken cancellationToken)
    {
        using var key = SecretKey.Generate();
        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), cancellationToken);
    }

    private string Header(int seconds, bool isDate) => isDate
        ? _time.GetUtcNow().AddSeconds(seconds).ToString("R", CultureInfo.InvariantCulture)
        : seconds.ToString(CultureInfo.InvariantCulture);

    /// <summary>Waits until the client starts a pause. The timer of the operation deadline is skipped.</summary>
    private async Task WaitForPauseAsync(TimeSpan expected)
    {
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        limit.CancelAfter(TimeSpan.FromSeconds(10));
        Assert.Equal(TimeSpan.FromSeconds(5), await _time.Timers.ReadAsync(limit.Token));
        Assert.Equal(expected, await _time.Timers.ReadAsync(limit.Token));
    }

    /// <summary>Starts a server that refuses the first request. Without jitter only the header sets the pause.</summary>
    private async Task<TransitFixture> StartAsync(int status, string? retryAfter)
    {
        var fixture = await TransitFixture.StartAsync(
            Ct,
            static x => (x.OperationTimeout, x.RetryBaseDelay) = (TimeSpan.FromSeconds(5), TimeSpan.Zero),
            x => x.AddSingleton<TimeProvider>(_time));
        fixture.Server.Override = context =>
        {
            if (fixture.Server.Requests.Count > 1)
            {
                return Task.FromResult(false);
            }

            context.Response.StatusCode = status;
            context.Response.Headers.RetryAfter = retryAfter;
            return Task.FromResult(true);
        };
        return fixture;
    }

    /// <summary>Real clock on which every pause ends at once. Only the operation deadline is a real timer.</summary>
    private sealed class InstantTimeProvider : TimeProvider
    {
        public List<TimeSpan> Pauses { get; } = [];

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            if (dueTime == TimeSpan.FromMinutes(1))
            {
                return base.CreateTimer(callback, state, dueTime, period);
            }

            Pauses.Add(dueTime);
            return base.CreateTimer(callback, state, TimeSpan.Zero, period);
        }
    }

    /// <summary>Controlled clock that reports the timers created on it.</summary>
    private sealed class RecordingTimeProvider : FakeTimeProvider
    {
        private readonly Channel<TimeSpan> _timers = Channel.CreateUnbounded<TimeSpan>();

        public ChannelReader<TimeSpan> Timers => _timers.Reader;

        public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
        {
            var timer = base.CreateTimer(callback, state, dueTime, period);
            _timers.Writer.TryWrite(dueTime);
            return timer;
        }
    }
}
