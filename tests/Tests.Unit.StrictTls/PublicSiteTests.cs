using System.Net.Security;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>
/// Revocation with the sites that public CAs keep for such checks. macOS does not ask the OCSP server of a test CA, so only this
/// proves there that a revoked certificate is refused because of its status. Only the handshake is made, no request is sent.
/// </summary>
public sealed class PublicSiteTests
{
    private const string Variable = "KEYSHIFT_PUBLIC_SITES";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("digicert-tls-rsa4096-root-g5.chain-demos.digicert.com")]
    [InlineData("test-dv-rsa.ssl.com")]
    public async Task Should_Accept_By_Default_When_Certificate_Is_Not_Revoked(string host)
    {
        Assert.Null(await HandshakeAsync(host, new VaultTransitOptions().CertificateRevocationMode));
    }

    [Theory]
    [InlineData("digicert-tls-rsa4096-root-g5-revoked.chain-demos.digicert.com")]
    [InlineData("revoked-rsa-dv.ssl.com")]
    public async Task Should_Refuse_By_Default_Only_Because_Certificate_Is_Revoked(string host)
    {
        var error = await HandshakeAsync(host, new VaultTransitOptions().CertificateRevocationMode);

        // The only flag of the chain: an unknown status is another refusal.
        Assert.EndsWith("The server certificate is not valid: Revoked.", error?.InnerException?.Message);
        Assert.Null(await HandshakeAsync(host, X509RevocationMode.NoCheck));
    }

    /// <summary>Returns the error of the handshake, or null when the server is accepted.</summary>
    private static async Task<Exception?> HandshakeAsync(string host, X509RevocationMode mode)
    {
        Assert.SkipUnless(
            Environment.GetEnvironmentVariable(Variable) == "1", $"Needs the internet: set {Variable}=1 to connect to public sites.");
        var connector = new HandshakeOnlyConnector();
        await using var fixture = await TransitFixture.StartAsync(
            Ct,
            x =>
            {
                x.Address = new UriBuilder("https", host).Uri;
                x.AllowInsecureHttp = false;
                x.CertificateRevocationMode = mode;
            },
            register: (services, id, options) => services.AddProvider(id, options, connector));

        await StrictStand.AssertRefusedAsync(fixture.Provider, Ct);

        Assert.Equal(1, connector.Attempts);
        return connector.Error;
    }

    /// <summary>The strict TLS with the options of the adapter. It closes the connection before the first request.</summary>
    private sealed class HandshakeOnlyConnector : ITlsConnector
    {
        private readonly StrictTlsConnector _connector = new();

        public string Mode => _connector.Mode;

        public int Attempts { get; private set; }

        public Exception? Error { get; private set; }

        public async ValueTask<TlsConnection> ConnectAsync(
            string host, int port, SslClientAuthenticationOptions options, CancellationToken cancellationToken)
        {
            Attempts++;
            try
            {
                var connection = await _connector.ConnectAsync(host, port, options, cancellationToken);
                await connection.Stream.DisposeAsync();
            }
            catch (Exception exception)
            {
                Error = exception;
                throw;
            }

            throw new AuthenticationException("The handshake is complete, the test needs nothing else.");
        }
    }
}
