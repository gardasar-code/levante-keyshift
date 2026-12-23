using System.Net.Sockets;
using Org.BouncyCastle.Tls;

namespace Levante.Keyshift.Vault.StrictTls;

/// <summary>
/// Asynchronous stream over the non-blocking mode of the library: the library only transforms bytes, and this class moves
/// them to and from the socket. One read and one write may run at the same time.
/// </summary>
/// <param name="socket">Connected socket. The stream owns it.</param>
internal sealed class StrictTlsStream(Socket socket) : Stream
{
    /// <summary>Largest plaintext of one TLS record.</summary>
    private const int MaxRecordSize = 16 * 1024;

    /// <summary>
    /// Guards the protocol. It is never held during I/O of this socket. During the handshake it is held while X509Chain checks
    /// the server certificate, which can include a blocking download of a CRL or an OCSP answer. Nothing else uses the stream then.
    /// </summary>
    private readonly Lock _lock = new();
    private readonly TlsClientProtocol _protocol = new();
    private readonly byte[] _received = new byte[MaxRecordSize + 512];

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>Completes the handshake. After an exception the stream must be disposed.</summary>
    public async Task HandshakeAsync(StrictTlsClient client, CancellationToken cancellationToken)
    {
        try
        {
            lock (_lock)
            {
                _protocol.Connect(client);
            }

            await SendOutputAsync(cancellationToken).ConfigureAwait(false);
            while (_protocol.IsHandshaking)
            {
                if (!await ReceiveAsync(cancellationToken).ConfigureAwait(false))
                {
                    throw new EndOfStreamException("The server closed the connection during the TLS handshake.");
                }

                await SendOutputAsync(cancellationToken).ConfigureAwait(false);
            }

            if (!_protocol.IsConnected)
            {
                throw new IOException("The TLS handshake did not complete.");
            }
        }
        catch (Exception exception) when (exception is not (OperationCanceledException or SocketException))
        {
            await SendAlertAsync(cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        try
        {
            while (true)
            {
                lock (_lock)
                {
                    if (_protocol.ApplicationDataAvailable > 0)
                    {
                        // An empty buffer means waiting for data. SocketsHttpHandler does so on idle connections.
                        return buffer.IsEmpty ? 0 : _protocol.ReadApplicationData(buffer.Span);
                    }

                    if (_protocol.IsClosed)
                    {
                        return 0;
                    }
                }

                if (!await ReceiveAsync(cancellationToken).ConfigureAwait(false))
                {
                    lock (_lock)
                    {
                        // Throws if the connection ended inside a record.
                        _protocol.CloseInput();
                    }

                    return 0;
                }
            }
        }
        catch (Exception exception)
        {
            throw Abort(exception);
        }
    }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        try
        {
            while (!buffer.IsEmpty)
            {
                var size = Math.Min(buffer.Length, MaxRecordSize);
                lock (_lock)
                {
                    _protocol.WriteApplicationData(buffer.Span[..size]);
                }

                buffer = buffer[size..];
                await SendOutputAsync(cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception exception)
        {
            throw Abort(exception);
        }
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    /// <summary>Each write sends its records at once.</summary>
    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush()
    {
    }

    /// <summary>Not supported: a synchronous call would block a thread. The adapter makes only asynchronous ones.</summary>
    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    /// <inheritdoc cref="Read(byte[], int, int)"/>
    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            socket.Dispose();
        }

        base.Dispose(disposing);
    }

    /// <summary>Passes the next bytes from the socket to the protocol.</summary>
    /// <returns><see langword="false"/> if the server closed the connection.</returns>
    private async ValueTask<bool> ReceiveAsync(CancellationToken cancellationToken)
    {
        var count = await socket.ReceiveAsync(_received.AsMemory(), cancellationToken).ConfigureAwait(false);
        if (count == 0)
        {
            return false;
        }

        lock (_lock)
        {
            _protocol.OfferInput(_received, 0, count);
        }

        return true;
    }

    private async ValueTask SendOutputAsync(CancellationToken cancellationToken)
    {
        byte[] output;
        lock (_lock)
        {
            output = new byte[_protocol.GetAvailableOutputBytes()];
            _protocol.ReadOutput(output, 0, output.Length);
        }

        ReadOnlyMemory<byte> rest = output;
        while (!rest.IsEmpty)
        {
            rest = rest[await socket.SendAsync(rest, cancellationToken).ConfigureAwait(false)..];
        }
    }

    /// <summary>Tells the server the reason. The error that caused the alert is more important than a failure to send it.</summary>
    private async ValueTask SendAlertAsync(CancellationToken cancellationToken)
    {
        try
        {
            await SendOutputAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (Exception exception) when (exception is IOException or SocketException
            or ObjectDisposedException or OperationCanceledException)
        {
            // The server has already closed the connection, or the operation has ended.
        }
    }

    /// <summary>After any error or cancellation the state of the records is unknown, so the connection is over.</summary>
    /// <returns>The exception to throw: a stream reports network errors as <see cref="IOException"/>.</returns>
    private Exception Abort(Exception exception)
    {
        socket.Dispose();
        return exception is IOException or OperationCanceledException
            ? exception
            : new IOException("The TLS connection failed.", exception);
    }
}
