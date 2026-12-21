using BenchmarkDotNet.Running;
using Levante.Keyshift.Tests.Benchmarks;

if (args is ["load", var address, var tokenFile])
{
    await TransitLoad.RunAsync(new Uri(address), tokenFile);
    return;
}

BenchmarkSwitcher.FromAssembly(typeof(Program).Assembly).Run(args);
