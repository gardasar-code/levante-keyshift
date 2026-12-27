using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Server.Kestrel.Https;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace Levante.Keyshift.Tests.Shared.Vault;

/// <summary>
/// In-process Transit: real HTTP and AES-GCM, key versions and <c>associated_data</c>. Like the verified servers,
/// <c>rewrap</c> ignores <c>associated_data</c>.
/// </summary>
internal sealed class FakeTransitServer : IAsyncDisposable
{
    /// <summary>Identifier in every successful response.</summary>
    public const string RequestId = "7d1f6b0a-52c3-4e98-b7a4-c1e0935d8f26";

    private readonly WebApplication _app;
    private readonly ConcurrentDictionary<string, byte[][]> _keys = new();

    private FakeTransitServer(WebApplication app) => _app = app;

    public Uri Address { get; private set; } = null!;

    /// <summary>Accepted tokens. An empty set accepts any token.</summary>
    public ConcurrentDictionary<string, byte> Tokens { get; } = new();

    public ConcurrentQueue<TransitRequest> Requests { get; } = new();

    /// <summary>Response override. Returns <see langword="true"/> if the request has already been handled.</summary>
    public Func<HttpContext, Task<bool>>? Override { get; set; }

    /// <summary>Client certificates presented in handshakes, each with the certificates sent after it.</summary>
    public ConcurrentQueue<string[]> ClientCertificates { get; } = new();

    /// <param name="ct">Cancellation.</param>
    /// <param name="certificate">Server certificate. HTTP without TLS if not set.</param>
    /// <param name="requireClientCertificate">Refuse connections without a client certificate. Any certificate is accepted.</param>
    public static async Task<FakeTransitServer> StartAsync(
        CancellationToken ct, X509Certificate2? certificate = null, bool requireClientCertificate = false)
    {
        FakeTransitServer? server = null;
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseKestrelCore().ConfigureKestrel(options => options.Listen(IPAddress.Loopback, 0, listen =>
        {
            if (certificate is not null)
            {
                listen.UseHttps(certificate, https =>
                {
                    if (requireClientCertificate)
                    {
                        https.ClientCertificateMode = ClientCertificateMode.RequireCertificate;
                        https.ClientCertificateValidation = (client, chain, _) =>
                        {
                            server!.ClientCertificates.Enqueue(
                                [client.Thumbprint, .. chain!.ChainPolicy.ExtraStore.Select(static x => x.Thumbprint)]);
                            return true;
                        };
                    }
                });
            }
        }));
        if (certificate is not null)
        {
            builder.WebHost.UseKestrelHttpsConfiguration();
        }

        builder.Logging.ClearProviders();
        var app = builder.Build();
        server = new FakeTransitServer(app);
        app.Run(server.HandleAsync);
        await app.StartAsync(ct);
        var address = app.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.Single();
        server.Address = new Uri(address);
        return server;
    }

    public FakeTransitServer AddKey(string name)
    {
        _keys[name] = [RandomNumberGenerator.GetBytes(32)];
        return this;
    }

    public void RotateKey(string name) => _keys[name] = [.. _keys[name], RandomNumberGenerator.GetBytes(32)];

    public async ValueTask DisposeAsync() => await _app.DisposeAsync();

    /// <summary>Responds the same way as Transit: <c>{"data":{name:value}}</c>.</summary>
    public static async Task<bool> RespondAsync(HttpContext context, string name, string value)
    {
        await context.Response.WriteAsJsonAsync(new Dictionary<string, object>
        {
            ["request_id"] = RequestId,
            ["data"] = new Dictionary<string, object> { [name] = value, ["key_version"] = 1 },
            ["warnings"] = Array.Empty<string>(),
        });
        return true;
    }

    private static byte[] Decode(JsonElement body, string name) =>
        body.TryGetProperty(name, out var value) ? value.GetBytesFromBase64() : [];

    private static string Encrypt(byte[][] versions, byte[] plaintext, byte[] associatedData)
    {
        var data = new byte[12 + plaintext.Length + 16];
        RandomNumberGenerator.Fill(data.AsSpan(0, 12));
        using var aes = new AesGcm(versions[^1], 16);
        aes.Encrypt(data.AsSpan(0, 12), plaintext, data.AsSpan(12, plaintext.Length), data.AsSpan(12 + plaintext.Length), associatedData);
        return $"vault:v{versions.Length}:{Convert.ToBase64String(data)}";
    }

    private static byte[] Decrypt(byte[][] versions, string ciphertext, byte[] associatedData)
    {
        var parts = ciphertext.Split(':');
        var data = Convert.FromBase64String(parts[2]);
        var plaintext = new byte[data.Length - 28];
        using var aes = new AesGcm(versions[int.Parse(parts[1].AsSpan(1), System.Globalization.CultureInfo.InvariantCulture) - 1], 16);
        aes.Decrypt(data.AsSpan(0, 12), data.AsSpan(12, plaintext.Length), data.AsSpan(12 + plaintext.Length), plaintext, associatedData);
        return plaintext;
    }

    private static async Task<bool> FailAsync(HttpContext context, int status, string error)
    {
        context.Response.StatusCode = status;
        await context.Response.WriteAsJsonAsync(new { errors = new[] { error } });
        return true;
    }

    /// <summary>
    /// Like the verified servers: one failed item gives 400 with the results of the others, and a failed <c>decrypt</c> item has both
    /// <c>error</c> and an empty <c>plaintext</c>.
    /// </summary>
    private static async Task RespondToBatchAsync(
        HttpContext context, string operation, byte[][] versions, JsonElement items, int? version)
    {
        var results = items.EnumerateArray().Select(item =>
        {
            var result = new Dictionary<string, object> { ["reference"] = item.GetProperty("reference").GetString()! };
            var binding = Decode(item, "associated_data");
            try
            {
                if (operation == "hmac")
                {
                    // Like Vault: "valid" is always in the result, and the default version is the latest one.
                    var number = version ?? versions.Length;
                    var index = HMACSHA256.HashData(versions[number - 1], Decode(item, "input"));
                    result["hmac"] = $"vault:v{number}:{Convert.ToBase64String(index)}";
                    result["valid"] = false;
                }
                else if (operation == "encrypt")
                {
                    result["ciphertext"] = Encrypt(versions, Decode(item, "plaintext"), binding);
                    result["key_version"] = versions.Length;
                }
                else
                {
                    result["plaintext"] = Convert.ToBase64String(
                        Decrypt(versions, item.GetProperty("ciphertext").GetString()!, binding));
                }
            }
            catch (Exception exception) when (exception is CryptographicException or FormatException or IndexOutOfRangeException)
            {
                result["plaintext"] = "";
                result["error"] = "cipher: message authentication failed";
            }

            return result;
        }).ToArray();
        context.Response.StatusCode = results.Any(static x => x.ContainsKey("error")) ? 400 : 200;
        await context.Response.WriteAsJsonAsync(new { request_id = RequestId, data = new { batch_results = results } });
    }

    private async Task HandleAsync(HttpContext context)
    {
        var token = context.Request.Headers["X-Vault-Token"].ToString();
        Requests.Enqueue(new TransitRequest(
            context.Request.Path, token, context.Request.Headers["X-Vault-Namespace"].ToString(), [.. context.Request.Headers.Keys]));
        if (Override is { } handler && await handler(context))
        {
            return;
        }

        if (!Tokens.IsEmpty && !Tokens.ContainsKey(token))
        {
            await FailAsync(context, 403, "permission denied");
            return;
        }

        var segments = context.Request.Path.Value!.Split('/');
        if (segments is not ["", "v1", "transit", var operation, var name] || !_keys.TryGetValue(name, out var versions))
        {
            await FailAsync(context, 400, "encryption key not found");
            return;
        }

        var body = await JsonSerializer.DeserializeAsync<JsonElement>(context.Request.Body);
        if (body.TryGetProperty("batch_input", out var items))
        {
            await RespondToBatchAsync(
                context, operation, versions, items, body.TryGetProperty("key_version", out var version) ? version.GetInt32() : null);
            return;
        }

        try
        {
            _ = operation switch
            {
                "encrypt" => await RespondAsync(
                    context, "ciphertext", Encrypt(versions, Decode(body, "plaintext"), Decode(body, "associated_data"))),
                "decrypt" => await RespondAsync(
                    context,
                    "plaintext",
                    Convert.ToBase64String(Decrypt(
                        versions, body.GetProperty("ciphertext").GetString()!, Decode(body, "associated_data")))),
                "rewrap" => await RespondAsync(
                    context, "ciphertext", Encrypt(versions, Decrypt(versions, body.GetProperty("ciphertext").GetString()!, []), [])),
                _ => await FailAsync(context, 404, "unsupported path"),
            };
        }
        catch (Exception exception) when (exception is CryptographicException or FormatException or IndexOutOfRangeException)
        {
            await FailAsync(context, 400, "cipher: message authentication failed");
        }
    }
}

internal sealed record TransitRequest(string Path, string Token, string Namespace, string[] Headers);
