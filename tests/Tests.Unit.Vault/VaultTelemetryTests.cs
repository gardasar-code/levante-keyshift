using System.Diagnostics.Metrics;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>Values from docs/reference/telemetry.md that alerts and dashboards rely on.</summary>
public sealed class VaultTelemetryTests : IDisposable
{
    private readonly ServiceProvider _metrics = new ServiceCollection().AddMetrics().BuildServiceProvider();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private IMeterFactory Factory => _metrics.GetRequiredService<IMeterFactory>();

    public void Dispose() => _metrics.Dispose();

    [Fact]
    public async Task Should_Record_Status_Of_Each_Attempt()
    {
        using var durations = new MetricCollector<double>(
            Factory, VaultTransitDiagnostics.MeterName, "keyshift.vault.request.duration");
        await using var fixture = await StartAsync(static x => x.MaxRetries = 2);
        fixture.Server.Override = context =>
        {
            switch (fixture.Server.Requests.Count)
            {
                case 1:
                    context.Abort();
                    return Task.FromResult(true);
                case 2:
                    context.Response.StatusCode = 503;
                    return Task.FromResult(true);
                default:
                    return Task.FromResult(false);
            }
        };

        await WrapAsync(fixture, Ct);

        var measurements = durations.GetMeasurementSnapshot();
        Assert.Equal(["connection_error", "503", "200"], measurements.Select(static x => x.Tags["status"]));
        Assert.All(measurements, static x => Assert.Equal(("encrypt", "vault-a"), (x.Tags["operation"], x.Tags["provider.id"])));
    }

    [Theory]
    [InlineData(true, "timeout")]
    [InlineData(false, "canceled")]
    public async Task Should_Tell_Timeout_From_Cancellation_When_Server_Hangs(bool isTimeout, string status)
    {
        using var durations = new MetricCollector<double>(
            Factory, VaultTransitDiagnostics.MeterName, "keyshift.vault.request.duration");
        await using var fixture = await StartAsync(
            x => x.OperationTimeout = isTimeout ? TimeSpan.FromMilliseconds(200) : TimeSpan.FromMinutes(1));
        using var source = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        fixture.Server.Override = async context =>
        {
            if (!isTimeout)
            {
                await source.CancelAsync();
            }

            await Task.Delay(Timeout.Infinite, context.RequestAborted).ContinueWith(static _ => { }, TaskScheduler.Default);
            return true;
        };

        await Assert.ThrowsAnyAsync<Exception>(() => WrapAsync(fixture, source.Token));

        Assert.Equal(status, Assert.Single(durations.GetMeasurementSnapshot()).Tags["status"]);
    }

    [Fact]
    public async Task Should_Report_Tls_Only_Until_Provider_Is_Disposed()
    {
        using var gauge = new MetricCollector<int>(Factory, VaultTransitDiagnostics.MeterName, "keyshift.vault.tls.info");
        await using (var fixture = await StartAsync())
        {
            _ = fixture.Provider;
            gauge.RecordObservableInstruments();
            Assert.Equal("none", Assert.Single(gauge.GetMeasurementSnapshot(clear: true)).Tags["tls.mode"]);
        }

        gauge.RecordObservableInstruments();

        Assert.Empty(gauge.GetMeasurementSnapshot());
    }

    private Task<TransitFixture> StartAsync(Action<VaultTransitOptions>? configure = null) =>
        TransitFixture.StartAsync(Ct, configure, x => x.AddSingleton(Factory));

    private static async Task WrapAsync(TransitFixture fixture, CancellationToken cancellationToken)
    {
        using var key = SecretKey.Generate();
        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), cancellationToken);
    }
}
