using System.Text.RegularExpressions;

namespace Levante.Keyshift.Tests.Package;

public sealed partial class PackageContentTests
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
    [InlineData(
        "Levante.Keyshift.EntityFrameworkCore",
        "Levante.Keyshift",
        "Microsoft.EntityFrameworkCore",
        "Microsoft.Extensions.Configuration.Binder",
        "Microsoft.Extensions.DependencyInjection.Abstractions",
        "Microsoft.Extensions.Logging.Abstractions",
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

    /// <summary>A package that uses internals of another one works only with the version it was built with.</summary>
    [Theory]
    [InlineData("Levante.Keyshift", "Levante.Keyshift.Abstractions")]
    [InlineData("Levante.Keyshift.Testing", "Levante.Keyshift.Abstractions")]
    [InlineData("Levante.Keyshift.Vault.StrictTls", "Levante.Keyshift.Vault")]
    public void Should_Require_Exact_Version_When_Package_Uses_Internals_Of_Another(string packageId, string dependencyId)
    {
        var (metadata, _) = PackageFeed.Open(packageId);
        var ns = metadata.Name.Namespace;

        var versions = metadata.Descendants(ns + "group").ToDictionary(
            static x => x.Attribute("targetFramework")!.Value,
            x => x.Elements(ns + "dependency").Single(y => y.Attribute("id")!.Value == dependencyId).Attribute("version")!.Value);

        Assert.Equal(TargetFrameworks, versions.Keys.Order());
        Assert.All(versions.Values, static x => Assert.Equal($"[{PackageFeed.Version}]", x));
    }

    /// <summary>nuget.org does not resolve links relative to the repository.</summary>
    [Theory]
    [InlineData("Levante.Keyshift.Abstractions")]
    [InlineData("Levante.Keyshift")]
    [InlineData("Levante.Keyshift.Vault")]
    [InlineData("Levante.Keyshift.Vault.StrictTls")]
    [InlineData("Levante.Keyshift.EntityFrameworkCore")]
    [InlineData("Levante.Keyshift.Testing")]
    public void Should_Have_Only_Absolute_Links_When_Readme_Is_Packed(string packageId)
    {
        var links = LinkPattern().Matches(PackageFeed.ReadText(packageId, "README.md")).Select(static x => x.Groups[1].Value).ToArray();

        Assert.NotEmpty(links);
        Assert.All(links, static x => Assert.StartsWith("https://", x, StringComparison.Ordinal));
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

    /// <summary>Targets of Markdown links and images, of link definitions and of HTML attributes.</summary>
    [GeneratedRegex("""(?:\]\(\s*<?|^\s*\[[^\]]+\]:\s*<?|(?:href|src)=["'])([^\s)>"']+)""", RegexOptions.Multiline)]
    private static partial Regex LinkPattern();
}
