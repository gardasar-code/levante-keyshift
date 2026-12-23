using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>TCP server that records every byte it receives, answers the first bytes with the given ones and does not speak TLS.</summary>
internal sealed class RawServer : IAsyncDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentQueue<byte[]> _received = new();
    private readonly ConcurrentBag<TcpClient> _clients = [];
    private readonly Func<byte[], byte[]>? _reply;
    private readonly bool _closesAfterReply;
    private int _connections;
    private int _closed;

    private RawServer(Func<byte[], byte[]>? reply, bool closesAfterReply)
    {
        _reply = reply;
        _closesAfterReply = closesAfterReply;
        _listener.Start();
        _ = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public int Connections => Volatile.Read(ref _connections);

    /// <summary>Connections that the client has closed.</summary>
    public int ClosedByClient => Volatile.Read(ref _closed);

    public byte[] Received => [.. _received.SelectMany(static x => x)];

    public string ReceivedText => Encoding.Latin1.GetString(Received);

    /// <param name="reply">Answer to the first bytes. Silence if not set.</param>
    /// <param name="closesAfterReply">Close the connection after the answer.</param>
    public static RawServer Start(byte[]? reply = null, bool closesAfterReply = false) =>
        new(reply is null ? null : _ => reply, closesAfterReply);

    /// <param name="reply">Answer to the first bytes, made from them.</param>
    public static RawServer Start(Func<byte[], byte[]> reply) => new(reply, closesAfterReply: false);

    public ValueTask DisposeAsync()
    {
        _listener.Dispose();
        foreach (var client in _clients)
        {
            client.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(CancellationToken.None);
                _clients.Add(client);
                Interlocked.Increment(ref _connections);
                _ = ServeAsync(client);
            }
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // The server is stopped.
        }
    }

    private async Task ServeAsync(TcpClient client)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                var buffer = new byte[16 * 1024];
                for (var isFirst = true; ; isFirst = false)
                {
                    var count = await stream.ReadAsync(buffer, CancellationToken.None);
                    if (count == 0)
                    {
                        break;
                    }

                    _received.Enqueue(buffer[..count]);
                    if (isFirst && _reply is not null)
                    {
                        await stream.WriteAsync(_reply(buffer[..count]), CancellationToken.None);
                    }

                    if (isFirst && _closesAfterReply)
                    {
                        return;
                    }
                }
            }
            catch (Exception exception) when (exception is IOException or ObjectDisposedException)
            {
                // The client reset the connection, or the server is stopped.
            }

            Interlocked.Increment(ref _closed);
        }
    }
}
