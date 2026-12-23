using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;

namespace Levante.Keyshift.Vault.StrictTls;

/// <summary>Opens connections with the hybrid group. It keeps no state, so nothing is resumed or shared.</summary>
internal sealed class StrictTlsConnector : ITlsConnector
{
    public string Mode => "require_x25519mlkem768";

    public async ValueTask<TlsConnection> ConnectAsync(
        string host, int port, SslClientAuthenticationOptions options, CancellationToken cancellationToken)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            await socket.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            var stream = new StrictTlsStream(socket);
            try
            {
                await stream.HandshakeAsync(new StrictTlsClient(host, options), cancellationToken).ConfigureAwait(false);
            }
            catch (Exception exception) when (exception is not OperationCanceledException)
            {
                // Whatever the reason is, a new attempt or another connection would not be better.
                throw new AuthenticationException("The TLS handshake with the required key exchange group failed.", exception);
            }

            return new TlsConnection(stream, "X25519MLKEM768");
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
