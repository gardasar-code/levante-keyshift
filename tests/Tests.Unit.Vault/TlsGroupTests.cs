using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>
/// The TLS key exchange group the adapter gets from the platform. .NET does not show the group, so OpenSSL terminates TLS and
/// reports it from the server side. <c>tls-groups.sh</c> runs these tests where they cannot be skipped.
/// </summary>
public sealed class TlsGroupTests
{
    private const string OpenSsl = "/usr/bin/openssl";

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("X25519MLKEM768", "X25519MLKEM768")]
    [InlineData("X25519MLKEM768:X25519:P-256", "X25519MLKEM768")]
    [InlineData("X25519", "X25519")]
    public async Task Should_Negotiate_Expected_Group_When_Server_Offers(string offered, string expected)
    {
        if (GetSkipReason() is { } reason)
        {
            Assert.Skip(reason);
        }

        var directory = Directory.CreateTempSubdirectory("keyshift-");
        try
        {
            var transit = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
            await using var tls = await OpenSslServer.StartAsync(directory.FullName, offered, transit.Address, Ct);
            await using var fixture = await TransitFixture.StartAsync(
                Ct,
                x =>
                {
                    x.Address = tls.Address;
                    x.AllowInsecureHttp = false;
                    x.CaCertificateFile = tls.CertificateFile;
                    x.CertificateRevocationMode = X509RevocationMode.NoCheck;
                },
                server: transit);
            using var key = SecretKey.Generate();

            await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);

            Assert.Single(transit.Requests);
            Assert.Equal(expected, await tls.StopAndGetGroupAsync(Ct));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    private static string? GetSkipReason()
    {
        if (!OperatingSystem.IsLinux())
        {
            return "The test needs Linux: on other systems .NET does not use OpenSSL for TLS.";
        }

        var version = SafeEvpPKeyHandle.OpenSslVersion;
        if (version < 0x30500000L)
        {
            return $"X25519MLKEM768 needs OpenSSL 3.5 or later, .NET uses 0x{version:X8}.";
        }

        return File.Exists(OpenSsl) ? null : $"The test server needs {OpenSsl}.";
    }

    /// <summary>Terminates TLS with the given groups and passes the decrypted bytes to a plain HTTP server.</summary>
    private sealed class OpenSslServer : IAsyncDisposable
    {
        private const string GroupPrefix = "Peer Temp Key: ";

        private readonly Process _process;
        private readonly TcpClient _backend;
        private readonly Task<string> _report;

        private OpenSslServer(Process process, TcpClient backend, int port, string certificateFile)
        {
            _process = process;
            _backend = backend;
            _report = process.StandardError.ReadToEndAsync(CancellationToken.None);
            Address = new Uri($"https://127.0.0.1:{port}");
            CertificateFile = certificateFile;
        }

        public Uri Address { get; }

        public string CertificateFile { get; }

        public static async Task<OpenSslServer> StartAsync(string directory, string groups, Uri backend, CancellationToken ct)
        {
            var certificateFile = Path.Combine(directory, "server.crt");
            var keyFile = Path.Combine(directory, "server.key");
            using (var key = ECDsa.Create(ECCurve.NamedCurves.nistP256))
            {
                var request = new CertificateRequest("CN=keyshift-test", key, HashAlgorithmName.SHA256);
                var names = new SubjectAlternativeNameBuilder();
                names.AddIpAddress(IPAddress.Loopback);
                request.CertificateExtensions.Add(names.Build());
                using var certificate = request.CreateSelfSigned(
                    DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1));
                await File.WriteAllTextAsync(certificateFile, certificate.ExportCertificatePem(), ct);
                await File.WriteAllTextAsync(keyFile, key.ExportPkcs8PrivateKeyPem(), ct);
            }

            var client = new TcpClient();
            await client.ConnectAsync(IPAddress.Loopback, backend.Port, ct);
            var port = GetFreePort();
            var process = Process.Start(new ProcessStartInfo(
                OpenSsl,
                ["s_server", "-accept", $"127.0.0.1:{port}", "-brief", "-groups", groups, "-cert", certificateFile, "-key", keyFile])
            {
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            var server = new OpenSslServer(process, client, port, certificateFile);
            _ = process.StandardOutput.BaseStream.CopyToAsync(client.GetStream(), CancellationToken.None);
            _ = client.GetStream().CopyToAsync(process.StandardInput.BaseStream, CancellationToken.None);
            while (!IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(x => x.Port == port))
            {
                Assert.False(process.HasExited, "openssl s_server did not start.");
                await Task.Delay(10, ct);
            }

            return server;
        }

        /// <summary>Returns the group of the only connection.</summary>
        public async Task<string> StopAndGetGroupAsync(CancellationToken ct)
        {
            _process.Kill();
            var report = await _report.WaitAsync(ct);
            var line = Assert.Single(
                report.Split('\n'), static x => x.StartsWith(GroupPrefix, StringComparison.Ordinal));
            return line[GroupPrefix.Length..].Split(',')[0];
        }

        public async ValueTask DisposeAsync()
        {
            _process.Kill();
            await _process.WaitForExitAsync(CancellationToken.None);
            _process.Dispose();
            _backend.Dispose();
        }

        private static int GetFreePort()
        {
            using var listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            return ((IPEndPoint)listener.LocalEndpoint).Port;
        }
    }
}
