using BenchmarkDotNet.Running;
using Levante.Keyshift.Tests.Benchmarks;

if (args is ["load", var address, var tokenFile, .. var ca])
{
    await TransitLoad.RunAsync(new TransitServer(new Uri(address), tokenFile, ca.FirstOrDefault()));
    return;
}

if (args is ["batch", var sourceAddress, var sourceTokenFile, var targetAddress, var targetTokenFile, var caFile])
{
    await BatchLoad.RunAsync(
        new TransitServer(new Uri(sourceAddress), sourceTokenFile, caFile),
        new TransitServer(new Uri(targetAddress), targetTokenFile, caFile));
    return;
}

BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
