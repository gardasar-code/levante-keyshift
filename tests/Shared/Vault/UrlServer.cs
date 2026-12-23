using System.Collections.Concurrent;
using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;

namespace Levante.Keyshift.Tests.Shared.Vault;

/// <summary>Records requests to the addresses written in a certificate.</summary>
internal sealed class UrlServer : IAsyncDisposable
{
    private readonly WebApplication _app;

    private UrlServer(WebApplication app) => _app = app;

    public byte[] Content { get; set; } = [];

    public ConcurrentQueue<string> Requests { get; } = new();

    public static async Task<UrlServer> StartAsync(CancellationToken ct)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseKestrelCore().ConfigureKestrel(static x => x.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        var server = new UrlServer(app);
        app.Run(async context =>
        {
            server.Requests.Enqueue(context.Request.Path);
            context.Response.ContentType = "application/pkix-crl";
            context.Response.ContentLength = server.Content.Length;
            await context.Response.Body.WriteAsync(server.Content, context.RequestAborted);
        });
        await app.StartAsync(ct);
        return server;
    }

    public string GetUrl(string file) => $"{_app.Urls.Single()}/{file}";

    public ValueTask DisposeAsync() => _app.DisposeAsync();
}
