using BenchmarkDotNet.Running;
using Levante.Keyshift.Tests.Benchmarks;
using Levante.Keyshift.Vault.StrictTls;

if (args is ["load", var address, var tokenFile, .. var ca])
{
    await TransitLoad.RunAsync(new TransitServer(new Uri(address), tokenFile, ca.FirstOrDefault()));
    return;
}

if (args is ["tls", var mode, var tlsAddress, var tlsTokenFile, var tlsCaFile])
{
    await TlsLoad.RunAsync(new TransitServer(new Uri(tlsAddress), tlsTokenFile, tlsCaFile), Enum.Parse<VaultTlsMode>(mode));
    return;
}

if (args is ["batch", var sourceAddress, var sourceTokenFile, var targetAddress, var targetTokenFile, var caFile, .. var scenario])
{
    await BatchLoad.RunAsync(
        new TransitServer(new Uri(sourceAddress), sourceTokenFile, caFile),
        new TransitServer(new Uri(targetAddress), targetTokenFile, caFile),
        scenario.FirstOrDefault());
    return;
}

BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
