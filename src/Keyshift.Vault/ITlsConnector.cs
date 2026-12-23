using System.Net.Security;

namespace Levante.Keyshift.Vault;

/// <summary>
/// Opens TLS connections to the server instead of the platform. HTTP stays in <see cref="System.Net.Http.SocketsHttpHandler"/>.
/// </summary>
internal interface ITlsConnector
{
    /// <summary>Requested mode for telemetry.</summary>
    string Mode { get; }

    /// <summary>Returns a connection whose handshake is complete and whose server is verified.</summary>
    /// <param name="host">Host from the options. The server certificate must be issued for it.</param>
    /// <param name="port">Port from the options.</param>
    /// <param name="options">Chain policy and client certificate, the same as for the platform TLS.</param>
    /// <param name="cancellationToken">Closes the socket at any stage.</param>
    /// <exception cref="System.Security.Authentication.AuthenticationException">
    /// The handshake failed for any reason. The adapter does not retry it.
    /// </exception>
    /// <exception cref="System.Net.Sockets.SocketException">There is no TCP connection. The adapter retries it.</exception>
    ValueTask<TlsConnection> ConnectAsync(
        string host, int port, SslClientAuthenticationOptions options, CancellationToken cancellationToken);
}

/// <param name="Stream">Encrypted stream. Owned by the caller.</param>
/// <param name="Group">Name of the negotiated key exchange group.</param>
internal readonly record struct TlsConnection(Stream Stream, string Group);
