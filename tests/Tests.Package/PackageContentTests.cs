namespace Levante.Keyshift.Tests.Package;

public sealed class PackageContentTests
{
    private static readonly string[] TargetFrameworks = ["net10.0", "net11.0"];

    /// <summary>
    /// Since .NET 11 these assemblies are part of Microsoft.NETCore.App, so NuGet drops them from the net11.0 group dependencies.
    /// </summary>
    private static readonly string[] ProvidedByNet11 =
    [
        "Microsoft.Extensions.DependencyInjection.Abstractions",
        "Microsoft.Extensions.Logging.Abstractions",
        "Microsoft.Extensions.Options",
    ];

    /// <summary>Package target frameworks and the Microsoft.Extensions.* line for each.</summary>
    public static TheoryData<string, string> Frameworks => new() { { "net10.0", "10.0." }, { "net11.0", "11.0." } };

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
    [InlineData(
        "Levante.Keyshift.Vault.StrictTls",
        "BouncyCastle.Cryptography",
        "Levante.Keyshift.Vault",
        "Microsoft.Extensions.Configuration.Binder",
        "Microsoft.Extensions.DependencyInjection.Abstractions",
        "Microsoft.Extensions.Options")]
    [InlineData("Levante.Keyshift.Testing", "Levante.Keyshift.Abstractions")]
    public void Should_Contain_Only_Expected_Content_When_Package_Is_Built(string packageId, params string[] dependencies)
    {
        var (metadata, files) = PackageFeed.Open(packageId);
        var ns = metadata.Name.Namespace;

        Assert.Equal("Apache-2.0", metadata.Element(ns + "license")?.Value);
        Assert.Contains("README.md", files);
        Assert.Equal("icon.png", metadata.Element(ns + "icon")?.Value);
        Assert.Contains("icon.png", files);
        Assert.Equal(
            TargetFrameworks.SelectMany(x => new[] { $"lib/{x}/{packageId}.dll", $"lib/{x}/{packageId}.xml" }).Order(),
            files.Where(static x => x.StartsWith("lib/", StringComparison.Ordinal)).Order());

        var groups = metadata.Descendants(ns + "group").ToDictionary(static x => x.Attribute("targetFramework")!.Value);
        Assert.Equal(TargetFrameworks, groups.Keys.Order());
        foreach (var (framework, group) in groups)
        {
            var expected = framework == "net11.0" ? dependencies.Except(ProvidedByNet11) : dependencies;
            Assert.Equal(expected, group.Elements(ns + "dependency").Select(static x => x.Attribute("id")!.Value).Order());
        }
    }

    /// <summary>The package uses internals of the adapter.</summary>
    [Theory]
    [InlineData("net10.0")]
    [InlineData("net11.0")]
    public void Should_Require_Exact_Adapter_Version_When_Strict_Tls_Is_Installed(string framework)
    {
        var (metadata, _) = PackageFeed.Open("Levante.Keyshift.Vault.StrictTls");
        var ns = metadata.Name.Namespace;

        var group = metadata.Descendants(ns + "group").Single(x => x.Attribute("targetFramework")!.Value == framework);
        var adapter = group.Elements(ns + "dependency").Single(static x => x.Attribute("id")!.Value == "Levante.Keyshift.Vault");

        Assert.Equal($"[{PackageFeed.Version}]", adapter.Attribute("version")!.Value);
    }

    [Theory]
    [MemberData(nameof(Frameworks))]
    public void Should_Depend_On_Extensions_Of_Same_Line_When_Target_Framework_Is_Selected(string framework, string line)
    {
        var (metadata, _) = PackageFeed.Open("Levante.Keyshift");
        var ns = metadata.Name.Namespace;

        var group = metadata.Descendants(ns + "group").Single(x => x.Attribute("targetFramework")!.Value == framework);
        var versions = group.Elements(ns + "dependency")
            .Where(static x => x.Attribute("id")!.Value.StartsWith("Microsoft.Extensions.", StringComparison.Ordinal))
            .Select(static x => x.Attribute("version")!.Value);

        Assert.All(versions, x => Assert.StartsWith(line, x, StringComparison.Ordinal));
    }
}
