using System.Net;
using System.Security.Cryptography.X509Certificates;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Levante.Keyshift.Vault.StrictTls;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Diagnostics.Metrics.Testing;

namespace Levante.Keyshift.Tests.Unit.StrictTls;

/// <summary>In-process Transit behind a TLS server with the hybrid group, and a provider that requires the group.</summary>
internal sealed class StrictStand : IAsyncDisposable
{
    private readonly TransitFixture _fixture;

    private StrictStand(TransitFixture fixture, BouncyCastleServer tls)
    {
        _fixture = fixture;
        Tls = tls;
    }

    public BouncyCastleServer Tls { get; }

    public FakeTransitServer Transit => _fixture.Server;

    public IKeyWrappingProvider Provider => _fixture.Provider;

    public static async Task<StrictStand> StartAsync(
        CancellationToken ct,
        Action<VaultTransitOptions>? configure = null,
        Action<IServiceCollection>? configureServices = null,
        Func<TestAuthority, IssuedCertificate>? issue = null,
        int[]? groups = null,
        bool requiresClientCertificate = false,
        TestAuthority? authority = null)
    {
        using var ownAuthority = authority is null ? new TestAuthority() : null;
        authority ??= ownAuthority!;
        var transit = (await FakeTransitServer.StartAsync(ct)).AddKey(TransitFixture.KeyName);
        var tls = BouncyCastleServer.Start(
            transit.Address,
            issue is null ? authority.IssuePem(IPAddress.Loopback) : issue(authority),
            groups,
            requiresClientCertificate: requiresClientCertificate);
        var fixture = await StartFixtureAsync(tls.Address, ct, authority.Pem, configure, configureServices, transit);
        return new StrictStand(fixture, tls);
    }

    /// <summary>Provider that requires the group, for any server.</summary>
    public static async Task<TransitFixture> StartFixtureAsync(
        Uri address,
        CancellationToken ct,
        string? authorityPem = null,
        Action<VaultTransitOptions>? configure = null,
        Action<IServiceCollection>? configureServices = null,
        FakeTransitServer? server = null,
        VaultTlsMode mode = VaultTlsMode.RequireX25519MLKEM768)
    {
        return await TransitFixture.StartAsync(
            ct,
            x =>
            {
                x.Address = address;
                x.AllowInsecureHttp = false;
                x.CertificateRevocationMode = X509RevocationMode.NoCheck;
                if (authorityPem is not null)
                {
                    // Next to the token file, which the fixture deletes together with its directory.
                    x.CaCertificateFile = Path.Combine(Path.GetDirectoryName(x.TokenFile)!, "ca.crt");
                    File.WriteAllText(x.CaCertificateFile, authorityPem);
                }

                configure?.Invoke(x);
            },
            configureServices,
            server,
            register: (services, id, options) => services.AddKeyshiftVaultTransit(id, options, mode));
    }

    public Task<byte[]> WrapAsync(CancellationToken ct) => WrapAsync(Provider, ct);

    public static async Task<byte[]> WrapAsync(IKeyWrappingProvider provider, CancellationToken ct)
    {
        using var key = SecretKey.Generate();
        return await provider.WrapAsync(key, TransitFixture.Context(), ct);
    }

    public static async Task<KeyProviderException> AssertRefusedAsync(IKeyWrappingProvider provider, CancellationToken ct)
    {
        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(provider, ct));
        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
        return error;
    }

    /// <summary>Attributes of the <c>keyshift.vault.tls.info</c> metric.</summary>
    public static string GetTlsInfo(IServiceProvider services)
    {
        using var collector = new MetricCollector<int>(
            services.GetRequiredService<System.Diagnostics.Metrics.IMeterFactory>(),
            VaultTransitDiagnostics.MeterName,
            "keyshift.vault.tls.info");
        collector.RecordObservableInstruments();
        var tags = Assert.Single(collector.GetMeasurementSnapshot()).Tags;
        return $"{tags["provider.id"]} {tags["tls.mode"]} {tags["tls.group"]}";
    }

    public string GetTlsInfo()
    {
        // The provider creates its metrics.
        _ = Provider;
        return GetTlsInfo(_fixture.Services);
    }

    /// <summary>Waits for something that another thread does at once. It fails only when that never happens.</summary>
    public static async Task WaitAsync(Func<bool> condition, CancellationToken ct, TimeSpan? limit = null)
    {
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(limit ?? TimeSpan.FromSeconds(30));
        while (!condition())
        {
            await Task.Delay(5, timeout.Token);
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _fixture.DisposeAsync();
        await Tls.DisposeAsync();
    }
}
