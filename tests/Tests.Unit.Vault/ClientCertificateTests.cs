using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Time.Testing;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>Client certificate: presenting it to the server and replacing the files without a restart.</summary>
public sealed class ClientCertificateTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");
    private readonly TestIssuer _root = TestIssuer.CreateRoot();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string CertificateFile => Path.Combine(_directory.FullName, "tls.crt");

    private string KeyFile => Path.Combine(_directory.FullName, "tls.key");

    public void Dispose()
    {
        _root.Dispose();
        _directory.Delete(recursive: true);
    }

    [Fact]
    public async Task Should_Present_Certificate_When_Files_Are_Configured()
    {
        var thumbprint = Write(_root);
        await using var fixture = await StartAsync();

        await WrapAsync(fixture);

        Assert.Equal(thumbprint, Assert.Single(fixture.Server.ClientCertificates)[0]);
    }

    [Fact]
    public async Task Should_Report_Unavailable_Provider_When_Server_Requires_Certificate_And_It_Is_Not_Configured()
    {
        await using var fixture = await StartAsync(static x => (x.ClientCertificateFile, x.ClientCertificateKeyFile) = (null, null));

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
        Assert.Empty(fixture.Server.Requests);
    }

    [Fact]
    public async Task Should_Send_Intermediates_When_File_Contains_Them()
    {
        using var intermediate = _root.IssueIntermediate();
        Write(intermediate, intermediate.Pem);
        await using var fixture = await StartAsync();

        await WrapAsync(fixture);

        Assert.Contains(intermediate.Thumbprint, Assert.Single(fixture.Server.ClientCertificates)[1..]);
    }

    [Fact]
    public async Task Should_Present_New_Certificate_When_Files_Are_Replaced()
    {
        var first = Write(_root);
        await using var fixture = await StartAsync();
        await WrapAsync(fixture);

        var second = Write(_root);
        await WrapAsync(fixture);

        Assert.Equal([first, second], fixture.Server.ClientCertificates.Select(static x => x[0]));
    }

    [Fact]
    public async Task Should_Keep_Connection_When_Files_Are_Not_Changed()
    {
        Write(_root);
        await using var fixture = await StartAsync();

        await WrapAsync(fixture);
        await WrapAsync(fixture);

        Assert.Single(fixture.Server.ClientCertificates);
    }

    [Fact]
    public async Task Should_Not_Check_Files_When_Interval_Has_Not_Passed()
    {
        Write(_root);
        await using var fixture = await StartAsync(static x => x.TokenRefreshInterval = TimeSpan.FromHours(1));
        await WrapAsync(fixture);

        Write(_root);
        await WrapAsync(fixture);

        Assert.Single(fixture.Server.ClientCertificates);
    }

    [Fact]
    public async Task Should_Keep_Previous_Pair_When_Only_One_File_Is_Replaced_Yet()
    {
        Write(_root);
        await using var fixture = await StartAsync();
        await WrapAsync(fixture);
        var oldCertificate = await File.ReadAllTextAsync(CertificateFile, Ct);
        var second = Write(_root);
        var newCertificate = await File.ReadAllTextAsync(CertificateFile, Ct);

        await File.WriteAllTextAsync(CertificateFile, oldCertificate, Ct);
        await WrapAsync(fixture);
        Assert.Single(fixture.Server.ClientCertificates);

        await File.WriteAllTextAsync(CertificateFile, newCertificate, Ct);
        await WrapAsync(fixture);
        Assert.Equal(second, fixture.Server.ClientCertificates.Last()[0]);
    }

    [Fact]
    public async Task Should_Keep_Previous_Pair_When_File_Temporarily_Disappears()
    {
        Write(_root);
        await using var fixture = await StartAsync();
        await WrapAsync(fixture);

        File.Delete(KeyFile);
        await WrapAsync(fixture);

        Assert.Single(fixture.Server.ClientCertificates);
    }

    [Fact]
    public async Task Should_Count_Failed_Reloads_Until_Recovery_When_Files_Do_Not_Match()
    {
        Write(_root);
        using var reloads = new VaultMetrics("keyshift.vault.reloads");
        var time = new FakeTimeProvider();
        await using var fixture = await StartAsync(static x => x.TokenRefreshInterval = TimeSpan.FromSeconds(10), x =>
        {
            reloads.Register(x);
            x.AddSingleton<TimeProvider>(time);
        });
        await WrapAsync(fixture);
        var oldCertificate = await File.ReadAllTextAsync(CertificateFile, Ct);
        var second = Write(_root);
        var newCertificate = await File.ReadAllTextAsync(CertificateFile, Ct);

        // The pair stays broken for two checks. Requests between the checks add nothing.
        await File.WriteAllTextAsync(CertificateFile, oldCertificate, Ct);
        await WrapAsync(fixture);
        Assert.Empty(reloads.Measurements);
        foreach (var _ in Enumerable.Range(0, 2))
        {
            time.Advance(TimeSpan.FromSeconds(10));
            await WrapAsync(fixture);
            await WrapAsync(fixture);
        }

        await File.WriteAllTextAsync(CertificateFile, newCertificate, Ct);
        time.Advance(TimeSpan.FromSeconds(10));
        await WrapAsync(fixture);
        time.Advance(TimeSpan.FromSeconds(10));
        await WrapAsync(fixture);

        const string failed = "kind=client_certificate outcome=failed provider.id=vault-a";
        Assert.Equal([failed, failed, "kind=client_certificate outcome=applied provider.id=vault-a"], reloads.Measurements);
        Assert.Equal(second, fixture.Server.ClientCertificates.Last()[0]);
    }

    [Fact]
    public async Task Should_Count_Only_Failed_Reload_When_File_Disappears_And_Returns()
    {
        Write(_root);
        using var reloads = new VaultMetrics("keyshift.vault.reloads");
        await using var fixture = await StartAsync(configureServices: reloads.Register);
        await WrapAsync(fixture);
        var key = await File.ReadAllTextAsync(KeyFile, Ct);

        File.Delete(KeyFile);
        await WrapAsync(fixture);
        await File.WriteAllTextAsync(KeyFile, key, Ct);
        await WrapAsync(fixture);

        Assert.Equal(["kind=client_certificate outcome=failed provider.id=vault-a"], reloads.Measurements);
    }

    [Fact]
    public async Task Should_Not_Count_Reload_When_Files_Are_Not_Changed()
    {
        Write(_root);
        using var reloads = new VaultMetrics("keyshift.vault.reloads");
        await using var fixture = await StartAsync(configureServices: reloads.Register);

        await WrapAsync(fixture);
        await WrapAsync(fixture);

        Assert.Empty(reloads.Measurements);
    }

    [Fact]
    public async Task Should_Finish_Request_When_Certificate_Is_Replaced_During_It()
    {
        Write(_root);
        await using var fixture = await StartAsync();
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var released = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        fixture.Server.Override = async _ =>
        {
            fixture.Server.Override = null;
            received.SetResult();
            await released.Task;
            return false;
        };
        var running = WrapAsync(fixture);
        await received.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);

        Write(_root);
        await WrapAsync(fixture);
        released.SetResult();

        await running;
        Assert.Equal(2, fixture.Server.ClientCertificates.Count);
        Assert.Equal(2, fixture.Server.Requests.Count);
    }

    [Fact]
    public async Task Should_Close_Replaced_Connections_After_Their_Last_Request()
    {
        Write(_root);
        var options = new VaultTransitOptions
        {
            // Nothing listens there: a request fails, but not because the connections are disposed.
            Address = new Uri("https://127.0.0.1:1"),
            TokenRefreshInterval = TimeSpan.Zero,
            ClientCertificateFile = CertificateFile,
            ClientCertificateKeyFile = KeyFile,
        };
        using var telemetry = new VaultTelemetry("vault-a", null);
        using var transport = new TransitTransport(options, telemetry, TimeProvider.System, null);
        var replaced = transport.Acquire();
        Write(_root);
        using var current = transport.Acquire();
        Assert.NotSame(replaced, current);
        Task SendAsync() => replaced.Http.SendAsync(new HttpRequestMessage(HttpMethod.Get, options.Address), Ct);

        var error = await Record.ExceptionAsync(SendAsync);
        Assert.False(error is null or ObjectDisposedException);
        replaced.Dispose();

        await Assert.ThrowsAsync<ObjectDisposedException>(SendAsync);
    }

    [Fact]
    public void Should_Accept_Options_When_Pair_Is_Valid()
    {
        Write(_root);

        Assert.DoesNotContain(Validate(), static x => x.StartsWith("LKS5418", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Report_Error_When_Key_Belongs_To_Another_Certificate()
    {
        Write(_root);
        var otherKey = File.ReadAllText(KeyFile);
        Write(_root);
        File.WriteAllText(KeyFile, otherKey);

        Assert.Contains(Validate(), static x => x.StartsWith("LKS5418", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Report_Error_When_Key_Is_Encrypted()
    {
        Write(_root);
        using var key = ECDsa.Create();
        key.ImportFromPem(File.ReadAllText(KeyFile));
        File.WriteAllText(KeyFile, key.ExportEncryptedPkcs8PrivateKeyPem(
            "password", new PbeParameters(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000)));

        Assert.Contains(Validate(), static x => x.StartsWith("LKS5418", StringComparison.Ordinal));
    }

    [Fact]
    public void Should_Report_Error_When_File_Has_No_Certificate()
    {
        Write(_root);
        File.WriteAllText(CertificateFile, "not a certificate");

        Assert.Contains(Validate(), static x => x.StartsWith("LKS5418", StringComparison.Ordinal));
    }

    private static async Task WrapAsync(TransitFixture fixture)
    {
        using var key = SecretKey.Generate();
        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);
    }

    private List<string> Validate() => VaultTransitOptionsValidator.Validate(
        new VaultTransitOptions { ClientCertificateFile = CertificateFile, ClientCertificateKeyFile = KeyFile });

    /// <summary>Writes a new certificate and its key.</summary>
    /// <returns>Thumbprint of the certificate.</returns>
    private string Write(TestIssuer issuer, string? chain = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var certificate = issuer.Issue("CN=keyshift-client", key, "1.3.6.1.5.5.7.3.2");
        File.WriteAllText(CertificateFile, $"{certificate.ExportCertificatePem()}\n{chain}");
        File.WriteAllText(KeyFile, key.ExportPkcs8PrivateKeyPem());
        return certificate.Thumbprint;
    }

    private async Task<TransitFixture> StartAsync(
        Action<VaultTransitOptions>? change = null, Action<IServiceCollection>? configureServices = null)
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        using var issued = _root.Issue("CN=keyshift-test", key, "1.3.6.1.5.5.7.3.1", IPAddress.Loopback);
        using var withKey = issued.CopyWithPrivateKey(key);
        var server = await FakeTransitServer.StartAsync(
            Ct, X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null), requireClientCertificate: true);
        var caFile = Path.Combine(_directory.FullName, "ca.crt");
        await File.WriteAllTextAsync(caFile, _root.Pem, Ct);
        return await TransitFixture.StartAsync(
            Ct,
            x =>
            {
                x.AllowInsecureHttp = false;
                x.CaCertificateFile = caFile;
                x.CertificateRevocationMode = X509RevocationMode.NoCheck;
                x.ClientCertificateFile = CertificateFile;
                x.ClientCertificateKeyFile = KeyFile;
                x.TokenRefreshInterval = TimeSpan.Zero;
                change?.Invoke(x);
            },
            configureServices,
            server: server.AddKey(TransitFixture.KeyName));
    }

    private sealed class TestIssuer : IDisposable
    {
        private readonly ECDsa _key;
        private readonly X509Certificate2 _certificate;

        private TestIssuer(X509Certificate2 certificate, ECDsa key)
        {
            _key = key;
            _certificate = certificate;
        }

        public string Pem => _certificate.ExportCertificatePem();

        public string Thumbprint => _certificate.Thumbprint;

        public static TestIssuer CreateRoot()
        {
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var request = CreateAuthorityRequest("Root", key);
            return new TestIssuer(request.CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-2), DateTimeOffset.UtcNow.AddDays(2)), key);
        }

        public TestIssuer IssueIntermediate()
        {
            var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using var issued = CreateAuthorityRequest("Intermediate", key).Create(
                _certificate, DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1), RandomNumberGenerator.GetBytes(8));
            return new TestIssuer(issued.CopyWithPrivateKey(key), key);
        }

        public X509Certificate2 Issue(string subject, ECDsa key, string usage, IPAddress? address = null)
        {
            var request = new CertificateRequest(subject, key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([new Oid(usage)], false));
            if (address is not null)
            {
                var names = new SubjectAlternativeNameBuilder();
                names.AddIpAddress(address);
                request.CertificateExtensions.Add(names.Build());
            }

            return request.Create(
                _certificate, DateTimeOffset.UtcNow.AddHours(-1), DateTimeOffset.UtcNow.AddHours(1), RandomNumberGenerator.GetBytes(8));
        }

        public void Dispose()
        {
            _certificate.Dispose();
            _key.Dispose();
        }

        private static CertificateRequest CreateAuthorityRequest(string name, ECDsa key)
        {
            var request = new CertificateRequest($"CN=Keyshift Test {name} {Guid.NewGuid():N}", key, HashAlgorithmName.SHA256);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign, true));
            return request;
        }
    }
}
