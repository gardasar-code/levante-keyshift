using System.Runtime.Loader;
using Microsoft.CodeAnalysis;
using Microsoft.CodeAnalysis.CSharp;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Design;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

/// <summary><c>dotnet ef</c> on this test project. The tool is pinned in <c>dotnet-tools.json</c>.</summary>
internal static class DotnetEf
{
    public const string Namespace = "Generated";

    // <project>/bin/<configuration>/<target framework>/
    private static readonly DirectoryInfo Output = new(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar));

    /// <summary>Runs the command and returns the texts of the generated files.</summary>
    public static async Task<string[]> GenerateAsync(CancellationToken ct, params string[] command)
    {
        var directory = Directory.CreateTempSubdirectory("keyshift-ef-");
        try
        {
            await PostgresFixture.RunAsync(
                "dotnet",
                ct,
                [
                    "tool", "run", "dotnet-ef", "--", .. command, "--output-dir", directory.FullName, "--namespace", Namespace,
                    "--context", nameof(TestDbContext), "--project", Output.Parent!.Parent!.Parent!.FullName,
                    "--configuration", Output.Parent.Name, "--framework", Output.Name, "--no-build",
                ]);
            return await Task.WhenAll(directory.GetFiles("*.cs").Select(x => File.ReadAllTextAsync(x.FullName, ct)));
        }
        finally
        {
            directory.Delete(recursive: true);
        }
    }

    /// <summary>Compiles the files that <c>dotnet ef dbcontext optimize</c> has generated and returns the model.</summary>
    public static IModel CompileModel(string[] sources)
    {
        var references = ((string)AppContext.GetData("TRUSTED_PLATFORM_ASSEMBLIES")!).Split(Path.PathSeparator);
        var compilation = CSharpCompilation.Create(
            "CompiledModel",
            sources.Select(static x => CSharpSyntaxTree.ParseText(x)),
            references.Select(static x => MetadataReference.CreateFromFile(x)),
            new CSharpCompilationOptions(OutputKind.DynamicallyLinkedLibrary));
        using var assembly = new MemoryStream();
        var result = compilation.Emit(assembly);
        Assert.True(result.Success, string.Join('\n', result.Diagnostics.Where(static x => x.Severity == DiagnosticSeverity.Error)));

        assembly.Position = 0;
        return (IModel)AssemblyLoadContext.Default.LoadFromStream(assembly)
            .GetType($"{Namespace}.{nameof(TestDbContext)}Model", throwOnError: true)!
            .GetProperty("Instance")!
            .GetValue(null)!;
    }
}

/// <summary>Used only by <c>dotnet ef</c>.</summary>
public sealed class DesignTimeFactory : IDesignTimeDbContextFactory<TestDbContext>
{
    public TestDbContext CreateDbContext(string[] args) =>
        new(new DbContextOptionsBuilder<TestDbContext>().UseNpgsql("Host=127.0.0.1;Port=1").Options);
}
