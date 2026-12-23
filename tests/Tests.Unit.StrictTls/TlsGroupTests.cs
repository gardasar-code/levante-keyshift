using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>
/// The same client against an independent implementation: OpenSSL terminates TLS and reports the group from its side.
/// <c>tls-groups.sh</c> runs these tests where they cannot be skipped.
/// </summary>
public sealed class TlsGroupTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-");

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _directory.Delete(recursive: true);

    [Theory]
    [InlineData("X25519MLKEM768")]
    [InlineData("X25519:P-256:X25519MLKEM768")]
    public async Task Should_Negotiate_Hybrid_Group_When_Native_Server_Has_It(string offered)
    {
        SkipIfNotVerifiable();
        await using var transit = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
        await using var tls = await OpenSslServer.StartAsync(_directory.FullName, offered, transit.Address, Ct);
        await using var fixture = await StartAsync(tls);

        await StrictStand.WrapAsync(fixture.Provider, Ct);
        await StrictStand.WrapAsync(fixture.Provider, Ct);

        Assert.Equal(2, transit.Requests.Count);
        Assert.Equal("X25519MLKEM768", await tls.StopAndGetGroupAsync(Ct));
    }

    [Fact]
    public async Task Should_Refuse_Without_Request_When_Native_Server_Lacks_Group()
    {
        SkipIfNotVerifiable();
        await using var transit = (await FakeTransitServer.StartAsync(Ct)).AddKey(TransitFixture.KeyName);
        await using var tls = await OpenSslServer.StartAsync(_directory.FullName, "X25519:P-256", transit.Address, Ct);
        await using var fixture = await StartAsync(tls);

        await StrictStand.AssertRefusedAsync(fixture.Provider, Ct);

        Assert.Empty(transit.Requests);
    }

    private static void SkipIfNotVerifiable()
    {
        if (OpenSslServer.GetSkipReason() is { } reason)
        {
            Assert.Skip($"Not verified on this system with a native server. {reason}");
        }
    }

    private static Task<TransitFixture> StartAsync(OpenSslServer tls) => StrictStand.StartFixtureAsync(
        tls.Address,
        Ct,
        configure: x =>
        {
            x.CaCertificateFile = tls.CertificateFile;
            x.CertificateRevocationMode = X509RevocationMode.NoCheck;
        });
}
