using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;

namespace Levante.Keyshift.Tests.Unit.Vault;

internal enum ConnectionFault
{
    None,

    /// <summary>The connection is accepted and stays open, but nothing passes through it.</summary>
    Silent,

    /// <summary>The connection is reset when a request arrives.</summary>
    ResetRequest,

    /// <summary>The connection is reset in the middle of a response.</summary>
    ResetResponse,
}

/// <summary>TCP proxy in front of a server that breaks connections the way a network does.</summary>
internal sealed class FaultyProxy : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly ConcurrentBag<TcpClient> _clients = [];
    private readonly ConcurrentQueue<Connection> _connections = new();
    private readonly int _target;
    private readonly ConnectionFault _firstFault;

    /// <param name="target">Port of the server.</param>
    /// <param name="firstFault">Fault of the first connection from its start. The others work.</param>
    public FaultyProxy(int target, ConnectionFault firstFault = ConnectionFault.None)
    {
        _target = target;
        _firstFault = firstFault;
        _listener.Start();
        _ = RunAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public int Accepted => _connections.Count;

    /// <summary>Breaks the connections that are open now. New ones work.</summary>
    public void Break(ConnectionFault fault)
    {
        foreach (var connection in _connections)
        {
            connection.Fault = fault;
        }
    }

    public void Dispose()
    {
        _listener.Stop();
        foreach (var client in _clients)
        {
            client.Dispose();
        }
    }

    private async Task RunAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync();
                var server = new TcpClient();
                _clients.Add(client);
                _clients.Add(server);
                var connection = new Connection { Fault = _connections.IsEmpty ? _firstFault : ConnectionFault.None };
                _connections.Enqueue(connection);
                await server.ConnectAsync(IPAddress.Loopback, _target);
                _ = PumpAsync(client, server, client, connection, ConnectionFault.ResetRequest);
                _ = PumpAsync(server, client, client, connection, ConnectionFault.ResetResponse);
            }
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // The test is over.
        }
    }

    private static async Task PumpAsync(
        TcpClient from, TcpClient to, TcpClient client, Connection connection, ConnectionFault reset)
    {
        try
        {
            var buffer = new byte[64 * 1024];
            int count;
            while ((count = await from.GetStream().ReadAsync(buffer)) > 0)
            {
                if (connection.Fault == reset)
                {
                    // The client has to read the start of the response before the reset drops the rest.
                    await to.GetStream().WriteAsync(buffer.AsMemory(0, reset == ConnectionFault.ResetResponse ? count - 5 : 0));
                    await Task.Delay(100);

                    // TcpClient.Close would send a FIN first, and Linux would report the end of the stream instead of a reset.
                    client.Client.Close(0);
                    return;
                }

                if (connection.Fault != ConnectionFault.Silent)
                {
                    await to.GetStream().WriteAsync(buffer.AsMemory(0, count));
                }
            }

            to.Client.Shutdown(SocketShutdown.Send);
        }
        catch (Exception exception) when (exception is IOException or SocketException or ObjectDisposedException
            or InvalidOperationException)
        {
            to.Dispose();
        }
    }

    private sealed class Connection
    {
        private volatile ConnectionFault _fault;

        public ConnectionFault Fault
        {
            get => _fault;
            set => _fault = value;
        }
    }
}
