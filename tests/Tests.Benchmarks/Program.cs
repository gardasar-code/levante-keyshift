using BenchmarkDotNet.Running;
using Levante.Keyshift.Tests.Benchmarks;

if (args is ["load", var address, var tokenFile, .. var ca])
{
    await TransitLoad.RunAsync(new TransitServer(new Uri(address), tokenFile, ca.FirstOrDefault()));
    return;
}

BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
