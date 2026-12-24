using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>Client certificate: presenting it to the server and replacing the files without a restart.</summary>
public sealed class ClientCertificateTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");
    private readonly TestAuthority _authority = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private string CertificateFile => Path.Combine(_directory.FullName, "tls.crt");

    private string KeyFile => Path.Combine(_directory.FullName, "tls.key");

    public void Dispose()
    {
        _authority.Dispose();
        _directory.Delete(recursive: true);
    }

    [Theory]
    [InlineData(false, 256)]
    [InlineData(false, 384)]
    [InlineData(false, 521)]
    [InlineData(true, 0)]
    public async Task Should_Present_Certificate_When_Files_Are_Configured(bool isRsa, int ecKeySize)
    {
        var thumbprint = Write(_authority, isRsa: isRsa, ecKeySize: ecKeySize);
        await using var stand = await StartAsync();

        await stand.WrapAsync(Ct);

        Assert.Equal([thumbprint], Assert.Single(stand.Tls.ClientCertificates));
    }

    [Fact]
    public async Task Should_Send_Intermediates_When_File_Contains_Them()
    {
        using var intermediate = _authority.IssueIntermediate();
        var thumbprint = Write(intermediate, intermediate.Pem);
        await using var stand = await StartAsync();

        await stand.WrapAsync(Ct);

        Assert.Equal([thumbprint, intermediate.Thumbprint], Assert.Single(stand.Tls.ClientCertificates));
    }

    /// <summary>In TLS 1.3 the server refuses the client after the client has finished its handshake.</summary>
    [Fact]
    public async Task Should_Refuse_Without_Retry_When_Server_Requires_Certificate_And_It_Is_Not_Configured()
    {
        await using var stand = await StartAsync(
            static x => (x.ClientCertificateFile, x.ClientCertificateKeyFile) = (null, null));

        await StrictStand.AssertRefusedAsync(stand.Provider, Ct);

        Assert.Empty(stand.Transit.Requests);
        Assert.Equal(1, stand.Tls.Connections);
    }

    [Fact]
    public async Task Should_Present_New_Certificate_When_Files_Are_Replaced()
    {
        var first = Write(_authority);
        await using var stand = await StartAsync();
        await stand.WrapAsync(Ct);
        await stand.WrapAsync(Ct);

        var second = Write(_authority);
        await stand.WrapAsync(Ct);

        Assert.Equal([first, second], stand.Tls.ClientCertificates.Select(static x => x[0]));
        Assert.Equal(3, stand.Transit.Requests.Count);
        await StrictStand.WaitAsync(() => stand.Tls.OpenConnections == 1, Ct);
    }

    private async Task<StrictStand> StartAsync(Action<VaultTransitOptions>? configure = null) => await StrictStand.StartAsync(
        Ct,
        x =>
        {
            x.ClientCertificateFile = CertificateFile;
            x.ClientCertificateKeyFile = KeyFile;
            x.TokenRefreshInterval = TimeSpan.Zero;
            configure?.Invoke(x);
        },
        requiresClientCertificate: true,
        authority: _authority);

    /// <summary>Writes a new certificate and its key.</summary>
    /// <returns>Thumbprint of the certificate.</returns>
    private string Write(TestAuthority issuer, string? chain = null, bool isRsa = false, int ecKeySize = 256)
    {
        var issued = issuer.IssuePem(usage: TestAuthority.ClientUsage, isRsa: isRsa, ecKeySize: ecKeySize);
        File.WriteAllText(CertificateFile, $"{issued.Pem}\n{chain}");
        File.WriteAllText(KeyFile, issued.PrivateKeyPem);
        using var certificate = X509Certificate2.CreateFromPem(issued.Pem);
        return certificate.Thumbprint;
    }
}
