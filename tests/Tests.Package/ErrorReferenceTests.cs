using System.Globalization;
using System.Text.RegularExpressions;

namespace Levante.Keyshift.Tests.Package;

public sealed partial class ErrorReferenceTests
{
    /// <summary>Identifiers from here on are compiler diagnostics of experimental API, not errors of the SDK.</summary>
    private const int FirstExperimentalId = 9001;

    [Theory]
    [InlineData("errors.md")]
    [InlineData("errors.ru.md")]
    public void Should_List_Exactly_Codes_Of_Sources_When_Reference_Is_Read(string file)
    {
        var table = File.ReadAllText(Path.Combine(PackageFeed.Repository, "docs", "reference", file));

        var documented = RowPattern().Matches(table)
            .SelectMany(static x => RangePattern().Matches(x.Groups[1].Value))
            .SelectMany(static x => Expand(x.Groups[1].Value, x.Groups[2].Value));

        Assert.Equal(ReadSourceCodes(), documented.Order());
    }

    /// <summary>Codes in message texts and the values of <c>KeyshiftErrorCode</c>.</summary>
    private static IEnumerable<int> ReadSourceCodes()
    {
        var source = Path.Combine(PackageFeed.Repository, "src");
        var texts = Directory.EnumerateFiles(source, "*.cs", SearchOption.AllDirectories)
            .Where(static x => !x.Split(Path.DirectorySeparatorChar).Contains("obj"))
            .SelectMany(static x => MessagePattern().Matches(File.ReadAllText(x)));
        var values = EnumValuePattern().Matches(
            File.ReadAllText(Path.Combine(source, "Keyshift.Abstractions", "KeyshiftErrorCode.cs")));
        return texts.Concat(values)
            .Select(static x => Parse(x.Groups[1].Value))
            .Where(static x => x < FirstExperimentalId)
            .Distinct()
            .Order();
    }

    private static IEnumerable<int> Expand(string first, string last)
    {
        var from = Parse(first);
        return Enumerable.Range(from, last.Length == 0 ? 1 : Parse(last) - from + 1);
    }

    private static int Parse(string code) => int.Parse(code, CultureInfo.InvariantCulture);

    /// <summary>First cell of a table row that starts with a code.</summary>
    [GeneratedRegex(@"^\| (\d{4}[^|]*)\|", RegexOptions.Multiline)]
    private static partial Regex RowPattern();

    [GeneratedRegex(@"(\d{4})(?:–(\d{4}))?")]
    private static partial Regex RangePattern();

    [GeneratedRegex(@"LKS(\d{4})")]
    private static partial Regex MessagePattern();

    [GeneratedRegex(@"= (\d{4}),")]
    private static partial Regex EnumValuePattern();
}
