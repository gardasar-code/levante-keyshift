using System.Net;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Org.BouncyCastle.Asn1.Ocsp;
using Org.BouncyCastle.Asn1.X509;
using Org.BouncyCastle.Crypto.Operators;
using Org.BouncyCastle.Ocsp;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.X509;
using CertificateStatus = Org.BouncyCastle.Ocsp.CertificateStatus;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>OCSP responder of a test CA: one answer for every certificate. The CA signs the answers itself.</summary>
internal sealed class OcspServer : IAsyncDisposable
{
    private readonly WebApplication _app;
    private int _requests;

    private OcspServer(WebApplication app) => _app = app;

    public string Url => $"{_app.Urls.Single()}/ocsp";

    public int Requests => Volatile.Read(ref _requests);

    public static async Task<OcspServer> StartAsync(TestAuthority authority, bool isRevoked, CancellationToken ct)
    {
        var builder = WebApplication.CreateEmptyBuilder(new WebApplicationOptions { EnvironmentName = "Production" });
        builder.WebHost.UseKestrelCore().ConfigureKestrel(static x => x.Listen(IPAddress.Loopback, 0));
        var app = builder.Build();
        var server = new OcspServer(app);
        app.Run(async context =>
        {
            Interlocked.Increment(ref server._requests);
            var response = CreateResponse(authority, await ReadRequestAsync(context.Request), isRevoked);
            context.Response.ContentType = "application/ocsp-response";
            context.Response.ContentLength = response.Length;
            await context.Response.Body.WriteAsync(response, context.RequestAborted);
        });
        await app.StartAsync(ct);
        return server;
    }

    public ValueTask DisposeAsync() => _app.DisposeAsync();

    /// <summary>RFC 6960, appendix A: the body of POST, or Base64 at the end of the path of GET.</summary>
    private static async Task<byte[]> ReadRequestAsync(HttpRequest request)
    {
        if (HttpMethods.IsGet(request.Method))
        {
            // The raw target: Base64 can hold an escaped slash.
            var target = request.HttpContext.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpRequestFeature>()!.RawTarget;
            return Convert.FromBase64String(Uri.UnescapeDataString(target["/ocsp/".Length..]));
        }

        using var body = new MemoryStream();
        await request.Body.CopyToAsync(body, request.HttpContext.RequestAborted);
        return body.ToArray();
    }

    private static byte[] CreateResponse(TestAuthority authority, byte[] encoded, bool isRevoked)
    {
        var request = new OcspReq(encoded);
        using var issuer = System.Security.Cryptography.X509Certificates.X509Certificate2.CreateFromPem(authority.Pem);
        var certificate = new X509Certificate(issuer.RawData);
        var now = DateTime.UtcNow;
        var generator = new BasicOcspRespGenerator(new RespID(certificate.SubjectDN));
        foreach (var item in request.GetRequestList())
        {
            generator.AddResponse(
                item.GetCertID(),
                isRevoked ? new RevokedStatus(now.AddMinutes(-1), CrlReason.KeyCompromise) : CertificateStatus.Good,
                now.AddMinutes(-1),
                now.AddHours(1),
                null);
        }

        if (request.GetExtensionValue(OcspObjectIdentifiers.PkixOcspNonce) is { } nonce)
        {
            var extensions = new X509ExtensionsGenerator();
            extensions.AddExtension(OcspObjectIdentifiers.PkixOcspNonce, false, nonce.GetOctets());
            generator.SetResponseExtensions(extensions.Generate());
        }

        var signer = new Asn1SignatureFactory("SHA256WITHECDSA", PrivateKeyFactory.CreateKey(authority.PrivateKey));
        return new OCSPRespGenerator().Generate(OcspRespStatus.Successful, generator.Generate(signer, [certificate], now)).GetEncoded();
    }
}
