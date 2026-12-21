namespace Levante.Keyshift.Tests.Package;

public sealed class PackageContentTests
{
    [Theory]
    [InlineData("Levante.Keyshift.Abstractions")]
    [InlineData(
        "Levante.Keyshift",
        "Levante.Keyshift.Abstractions",
        "Microsoft.Extensions.Configuration.Binder",
        "Microsoft.Extensions.DependencyInjection.Abstractions",
        "Microsoft.Extensions.Logging.Abstractions",
        "Microsoft.Extensions.Options")]
    [InlineData(
        "Levante.Keyshift.Vault",
        "Levante.Keyshift.Abstractions",
        "Microsoft.Extensions.Configuration.Binder",
        "Microsoft.Extensions.DependencyInjection.Abstractions",
        "Microsoft.Extensions.Options")]
    [InlineData("Levante.Keyshift.Testing", "Levante.Keyshift.Abstractions")]
    public void Should_Contain_Only_Expected_Content_When_Package_Is_Built(string packageId, params string[] dependencies)
    {
        var (metadata, files) = PackageFeed.Open(packageId);
        var ns = metadata.Name.Namespace;

        Assert.Equal("Apache-2.0", metadata.Element(ns + "license")?.Value);
        Assert.Equal(dependencies, metadata.Descendants(ns + "dependency").Select(static x => x.Attribute("id")!.Value).Order());
        Assert.Contains("README.md", files);
        Assert.Equal(
            [$"lib/net10.0/{packageId}.dll", $"lib/net10.0/{packageId}.xml"],
            files.Where(static x => x.StartsWith("lib/", StringComparison.Ordinal)).Order());
    }
}
