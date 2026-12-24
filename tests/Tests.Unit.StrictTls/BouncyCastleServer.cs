using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;
using CertificateRequest = Org.BouncyCastle.Tls.CertificateRequest;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>
/// Terminates TLS with the given groups and passes the decrypted bytes to a plain HTTP server. It runs in the process on
/// every operating system, also where the TLS of the platform does not know the hybrid group.
/// </summary>
internal sealed class BouncyCastleServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly ConcurrentDictionary<TcpClient, byte> _open = new();
    private readonly Uri _backend;
    private readonly IssuedCertificate _certificate;
    private readonly string[] _intermediates;
    private readonly int[] _groups;
    private readonly bool _requiresClientCertificate;
    private int _connections;
    private int _writes;

    private BouncyCastleServer(
        Uri backend, IssuedCertificate certificate, string[] intermediates, int[] groups, bool requiresClientCertificate, IPAddress address)
    {
        _listener = new TcpListener(address, 0);
        _backend = backend;
        _certificate = certificate;
        _intermediates = intermediates;
        _groups = groups;
        _requiresClientCertificate = requiresClientCertificate;
        _listener.Start();
        _ = AcceptAsync();
    }

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    public Uri Address => new($"https://127.0.0.1:{Port}");

    /// <summary>Accepted TCP connections, also the refused ones.</summary>
    public int Connections => Volatile.Read(ref _connections);

    /// <summary>TCP connections that the client has not closed yet.</summary>
    public int OpenConnections => _open.Count;

    /// <summary>Writes to all clients, also the incomplete ones.</summary>
    public int Writes => Volatile.Read(ref _writes);

    /// <summary>Extensions of each ClientHello.</summary>
    public ConcurrentQueue<IDictionary<int, byte[]>> ClientHellos { get; } = new();

    /// <summary>Group of each complete handshake.</summary>
    public ConcurrentQueue<string> Groups { get; } = new();

    /// <summary>Thumbprints of each presented client certificate and of the certificates sent after it.</summary>
    public ConcurrentQueue<string[]> ClientCertificates { get; } = new();

    /// <summary>If set, only this many bytes of the next record leave the server, and nothing after them.</summary>
    public int? BytesUntilStall { get; set; }

    public static BouncyCastleServer Start(
        Uri backend,
        IssuedCertificate certificate,
        int[]? groups = null,
        string[]? intermediates = null,
        bool requiresClientCertificate = false,
        IPAddress? address = null) =>
        new(
            backend,
            certificate,
            intermediates ?? [],
            groups ?? [NamedGroup.X25519MLKEM768],
            requiresClientCertificate,
            address ?? IPAddress.Loopback);

    public ValueTask DisposeAsync()
    {
        _listener.Dispose();
        foreach (var client in _open.Keys)
        {
            client.Dispose();
        }

        return ValueTask.CompletedTask;
    }

    private static byte[] ReadPem(string pem)
    {
        using var certificate = X509Certificate2.CreateFromPem(pem);
        return certificate.RawData;
    }

    private async Task AcceptAsync()
    {
        try
        {
            while (true)
            {
                var client = await _listener.AcceptTcpClientAsync(CancellationToken.None);
                Interlocked.Increment(ref _connections);
                _open[client] = 0;
                _ = Task.Factory.StartNew(
                    () => Serve(client), CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            }
        }
        catch (Exception exception) when (exception is SocketException or ObjectDisposedException)
        {
            // The server is stopped.
        }
    }

    /// <summary>The blocking API of the library: this thread sends to the client, one more reads from it.</summary>
    private void Serve(TcpClient client)
    {
        using var backend = new TcpClient();
        try
        {
            var protocol = new TlsServerProtocol(new StallingStream(this, client.GetStream()));
            protocol.Accept(new Server(this));
            backend.Connect(IPAddress.Loopback, _backend.Port);
            var reading = new Thread(() =>
            {
                try
                {
                    protocol.Stream.CopyTo(backend.GetStream());
                }
                catch (Exception exception) when (exception is IOException or InvalidOperationException)
                {
                    // The client closed the connection.
                }

                _open.TryRemove(client, out _);
                backend.Dispose();
            })
            {
                IsBackground = true,
            };
            reading.Start();
            backend.GetStream().CopyTo(protocol.Stream);
            protocol.Close();
        }
        catch (Exception exception) when (exception is IOException or SocketException or InvalidOperationException)
        {
            // A refused handshake or a closed connection.
        }
        finally
        {
            client.Dispose();
            _open.TryRemove(client, out _);
        }
    }

    private sealed class Server(BouncyCastleServer owner)
        : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
    {
        public override int[] GetSupportedGroups() => owner._groups;

        public override void ProcessClientExtensions(IDictionary<int, byte[]> clientExtensions)
        {
            owner.ClientHellos.Enqueue(new Dictionary<int, byte[]>(clientExtensions));
            base.ProcessClientExtensions(clientExtensions);
        }

        public override void NotifyHandshakeComplete()
        {
            base.NotifyHandshakeComplete();
            owner.Groups.Enqueue(NamedGroup.GetName(m_context.SecurityParameters.NegotiatedGroup));
        }

        public override TlsCredentials GetCredentials()
        {
            var crypto = (BcTlsCrypto)Crypto;
            var entries = owner._intermediates.Prepend(owner._certificate.Pem)
                .Select(x => new CertificateEntry(crypto.CreateCertificate(ReadPem(x)), null)).ToArray();
            using var certificate = X509Certificate2.CreateFromPem(owner._certificate.Pem);
            using var ecdsa = certificate.GetECDsaPublicKey();
            return new BcDefaultTlsCredentialedSigner(
                new TlsCryptoParameters(m_context),
                crypto,
                PrivateKeyFactory.CreateKey(owner._certificate.PrivateKey),
                new Certificate([], entries),
                SignatureScheme.GetSignatureAndHashAlgorithm(ecdsa?.KeySize switch
                {
                    null => SignatureScheme.rsa_pss_rsae_sha256,
                    256 => SignatureScheme.ecdsa_secp256r1_sha256,
                    384 => SignatureScheme.ecdsa_secp384r1_sha384,
                    _ => SignatureScheme.ecdsa_secp521r1_sha512,
                }));
        }

        public override CertificateRequest GetCertificateRequest() => owner._requiresClientCertificate
            ? new CertificateRequest([], TlsUtilities.GetDefaultSupportedSignatureAlgorithms(m_context), null, null)
            : null!;

        public override void NotifyClientCertificate(Certificate clientCertificate)
        {
            if (clientCertificate.IsEmpty)
            {
                throw new TlsFatalAlert(AlertDescription.certificate_required);
            }

            owner.ClientCertificates.Enqueue([.. clientCertificate.GetCertificateList().Select(static x =>
            {
                using var certificate = X509CertificateLoader.LoadCertificate(x.GetEncoded());
                return certificate.Thumbprint;
            })]);
        }

        protected override IList<ProtocolName> GetProtocolNames() => [ProtocolName.Http_2_Tls, ProtocolName.Http_1_1];
    }

    private sealed class StallingStream(BouncyCastleServer owner, NetworkStream inner) : Stream
    {
        private bool _isStalled;

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => true;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() => inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => inner.Read(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count)
        {
            if (_isStalled)
            {
                return;
            }

            if (owner.BytesUntilStall is { } limit)
            {
                _isStalled = true;
                count = Math.Min(count, limit);
            }

            inner.Write(buffer, offset, count);
            Interlocked.Increment(ref owner._writes);
        }

        protected override void Dispose(bool disposing)
        {
            inner.Dispose();
            base.Dispose(disposing);
        }
    }
}
