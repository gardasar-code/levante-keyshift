using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>
/// The TLS key exchange group the adapter gets from the platform. .NET does not show the group, so OpenSSL terminates TLS and
/// reports it from the server side. <c>tls-groups.sh</c> runs these tests where they cannot be skipped.
/// </summary>
public sealed class TlsGroupTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("X25519MLKEM768", "X25519MLKEM768")]
    [InlineData("X25519MLKEM768:X25519:P-256", "X25519MLKEM768")]
    [InlineData("X25519", "X25519")]
    public async Task Should_Negotiate_Expected_Group_When_Server_Offers(string offered, string expected)
    {
        if (OpenSslServer.GetSkipReason() is { } reason)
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
}
