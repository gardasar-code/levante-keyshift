using System.Diagnostics.Metrics;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>One adapter counter of one test. Parallel tests do not get into it.</summary>
internal sealed class VaultMetrics(string counter) : IDisposable
{
    private readonly ServiceProvider _services = new ServiceCollection().AddMetrics().BuildServiceProvider();
    private MetricCollector<long>? _collector;

    /// <summary>Each measurement with all its attributes, ordered by name.</summary>
    public IEnumerable<string> Measurements => _collector!.GetMeasurementSnapshot().Select(static x =>
        string.Join(' ', x.Tags.OrderBy(static tag => tag.Key, StringComparer.Ordinal).Select(static tag => $"{tag.Key}={tag.Value}")));

    public void Register(IServiceCollection services)
    {
        var factory = _services.GetRequiredService<IMeterFactory>();
        _collector = new MetricCollector<long>(factory, VaultTransitDiagnostics.MeterName, counter);
        services.AddSingleton(factory);
    }

    public void Dispose()
    {
        _collector?.Dispose();
        _services.Dispose();
    }
}
