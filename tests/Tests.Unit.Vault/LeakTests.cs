using System.Diagnostics;
using System.Diagnostics.Metrics;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Testing;

namespace Levante.Keyshift.Tests.Unit.Vault;

[Trait("Acceptance", "T15")]
public sealed class LeakTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Fact]
    public async Task Should_Not_Expose_Token_Key_Name_Or_Data_Key_When_Requests_Are_Observed()
    {
        var captured = new List<string>();
        void Capture(string? text)
        {
            lock (captured)
            {
                captured.Add(text ?? "");
            }
        }

        using var activities = new ActivityListener
        {
            ShouldListenTo = static x => x.Name.StartsWith("System.Net", StringComparison.Ordinal)
                || x.Name.StartsWith("Levante", StringComparison.Ordinal),
            Sample = static (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = x => Capture(
                $"activity {x.DisplayName} {string.Join(' ', x.TagObjects)} {string.Join(' ', x.Events.SelectMany(static item => item.Tags))}"),
        };
        ActivitySource.AddActivityListener(activities);
        using var diagnostics = DiagnosticListener.AllListeners.Subscribe(new Observer<DiagnosticListener>(listener =>
        {
            if (listener.Name == "HttpHandlerDiagnosticListener")
            {
                listener.Subscribe(new Observer<KeyValuePair<string, object?>>(x => Capture($"diagnostic {x.Key} {x.Value}")));
            }
        }));
        using var meters = new MeterListener
        {
            InstrumentPublished = static (instrument, listener) =>
            {
                if (instrument.Meter.Name is "System.Net.Http" or "Levante.Keyshift.Vault")
                {
                    listener.EnableMeasurementEvents(instrument);
                }
            },
        };
        meters.SetMeasurementEventCallback<double>((x, _, tags, _) => Capture($"metric {x.Name} {string.Join(' ', tags.ToArray())}"));
        meters.SetMeasurementEventCallback<long>((x, _, tags, _) => Capture($"metric {x.Name} {string.Join(' ', tags.ToArray())}"));
        meters.Start();

        await using var fixture = await TransitFixture.StartAsync(
            Ct, configureServices: static x => x.AddFakeLogging(), token: "marker-token");
        using var source = new ActivitySource(KeyshiftDiagnostics.ActivitySourceName);
        using var span = source.StartActivity("keyshift.encrypt")!;
        using var key = SecretKey.Generate();
        var dataKey = Convert.ToBase64String(key.DangerousGetBuffer());
        var wrapped = await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);
        foreach (var status in new[] { 400, 403, 503 })
        {
            fixture.Server.Override = async context =>
            {
                context.Response.StatusCode = status;
                await context.Response.Body.WriteAsync("marker-server-error"u8.ToArray());
                return true;
            };
            using var destination = SecretKey.CreateEmpty();
            var error = await Assert.ThrowsAsync<KeyProviderException>(
                () => fixture.Provider.UnwrapAsync(wrapped, destination, TransitFixture.Context(), Ct));
            Capture($"exception {error}");
        }

        using (var destination = SecretKey.CreateEmpty())
        {
            fixture.Server.Override = null;
            await fixture.Provider.UnwrapAsync(wrapped, destination, TransitFixture.Context(), Ct);
        }

        using (var destination = SecretKey.CreateEmpty())
        {
            var errors = await ((IBatchKeyWrappingProvider)fixture.Provider).UnwrapBatchAsync(
                TransitFixture.KeyId, [new UnwrapBatchItem(wrapped, destination, TransitFixture.Context(2).Binding)], Ct);
            Capture($"exception {Assert.Single(errors).Error}");
        }

        var digest = System.Security.Cryptography.SHA256.HashData("marker-value"u8);
        var indexer = (IIndexKeyProvider)fixture.Provider;
        var index = Assert.Single(await indexer.ComputeIndexBatchAsync(TransitFixture.KeyId, [digest], Ct)).Index;
        fixture.Server.Override = static async context =>
        {
            context.Response.StatusCode = 400;
            await context.Response.Body.WriteAsync("marker-server-error"u8.ToArray());
            return true;
        };
        Capture($"exception {await Assert.ThrowsAsync<KeyProviderException>(
            () => indexer.ComputeIndexBatchAsync(TransitFixture.KeyId, [digest], Ct))}");

        span.Stop();

        // Listeners are process-wide: parallel tests keep writing to the list, so a snapshot is checked.
        string[] snapshot;
        lock (captured)
        {
            snapshot = [.. captured];
        }

        Assert.Contains(snapshot, static x => x.StartsWith("metric keyshift.vault.request.duration", StringComparison.Ordinal));
        Assert.Contains(snapshot, static x => x.StartsWith("metric keyshift.vault.retries", StringComparison.Ordinal));

        // The identifier is unique for every request, so it is allowed only in spans.
        Assert.Contains(snapshot, static x => x.StartsWith("activity keyshift.encrypt", StringComparison.Ordinal)
            && x.Contains(FakeTransitServer.RequestId, StringComparison.Ordinal));
        Assert.DoesNotContain(snapshot, static x => !x.StartsWith("activity", StringComparison.Ordinal)
            && x.Contains(FakeTransitServer.RequestId, StringComparison.Ordinal));
        Assert.Contains(snapshot, static x => x.StartsWith("metric", StringComparison.Ordinal) && x.Contains("hmac", StringComparison.Ordinal));
        string[] forbidden =
        [
            "marker",
            dataKey,
            TransitFixture.KeyName,
            System.Text.Encoding.ASCII.GetString(wrapped),
            Convert.ToBase64String(digest),
            Convert.ToBase64String(index.Span),
        ];
        Assert.All(snapshot, text => Assert.All(forbidden, x => Assert.DoesNotContain(x, text, StringComparison.Ordinal)));
    }

    private sealed class Observer<T>(Action<T> next) : IObserver<T>
    {
        public void OnCompleted()
        {
        }

        public void OnError(Exception error)
        {
        }

        public void OnNext(T value) => next(value);
    }
}
