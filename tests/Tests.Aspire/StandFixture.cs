using Aspire.Hosting;
using Aspire.Hosting.ApplicationModel;
using Aspire.Hosting.Testing;
using Levante.Keyshift.Samples.AppHost;
using Levante.Keyshift.Tests.Aspire;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

[assembly: AssemblyFixture(typeof(StandFixture))]

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>Один стенд на сборку: Vault, OpenBao и демо. Каждый тест создаёт собственные ключи и токены.</summary>
public sealed class StandFixture : IAsyncLifetime
{
    private static readonly TimeSpan StartTimeout = TimeSpan.FromMinutes(3);

    private readonly DirectoryInfo _runtime = Directory.CreateTempSubdirectory("keyshift-stand-");
    private DistributedApplication? _app;

    internal DistributedApplication App => _app!;

    internal string RuntimeDirectory => _runtime.FullName;

    public async ValueTask InitializeAsync()
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(TestContext.Current.CancellationToken);
        timeout.CancelAfter(StartTimeout);
        var builder = await DistributedApplicationTestingBuilder.CreateAsync<TransitServerResource>(
            [$"--Keyshift:RuntimeDirectory={_runtime.FullName}"], timeout.Token);

        // Серверы в режиме разработки печатают корневой токен, поэтому их журнал не должен попасть в вывод CI.
        builder.Services.AddLogging(static logging => logging.AddFilter(
            static (category, level) => level >= LogLevel.Warning
                && !(category?.Contains(".Resources.", StringComparison.Ordinal) ?? false)));
        _app = await builder.BuildAsync(timeout.Token);
        await _app.StartAsync(timeout.Token);
        await Task.WhenAll(
            _app.ResourceNotifications.WaitForResourceHealthyAsync("vault", timeout.Token),
            _app.ResourceNotifications.WaitForResourceHealthyAsync("openbao", timeout.Token));
    }

    public async ValueTask DisposeAsync()
    {
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        _runtime.Delete(recursive: true);
    }

    internal Uri GetAddress(string server) => new(App.GetEndpoint(server, TransitServerResource.EndpointName).GetLeftPart(UriPartial.Authority));

    internal async Task<TransitAdmin> CreateAdminAsync(string server, CancellationToken ct)
    {
        var resource = App.Services.GetRequiredService<DistributedApplicationModel>().Resources
            .OfType<TransitServerResource>().Single(x => x.Name == server);
        return new TransitAdmin(GetAddress(server), (await resource.RootToken.GetValueAsync(ct))!);
    }
}
