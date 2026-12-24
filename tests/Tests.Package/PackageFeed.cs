using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Xml.Linq;

namespace Levante.Keyshift.Tests.Package;

/// <summary>Built packages in the <c>artifacts</c> directory. Run <c>dotnet pack</c> before the tests.</summary>
internal static class PackageFeed
{
    public static string Repository { get; } = FindRepository();

    public static string Directory { get; } = Path.Combine(Repository, "artifacts");

    /// <summary>Version of the latest build.</summary>
    public static string Version { get; } = System.IO.Directory
        .GetFiles(Directory, "Levante.Keyshift.Abstractions.*.nupkg")
        .OrderByDescending(File.GetLastWriteTimeUtc)
        .Select(static x => Path.GetFileNameWithoutExtension(x)["Levante.Keyshift.Abstractions.".Length..])
        .FirstOrDefault()
        ?? throw new InvalidOperationException("No packages. Run: dotnet pack Levante.Keyshift.slnx -c Release -o artifacts");

    public static (XElement Metadata, string[] Files) Open(string packageId)
    {
        using var archive = ZipFile.OpenRead(Path.Combine(Directory, $"{packageId}.{Version}.nupkg"));
        using var stream = archive.GetEntry($"{packageId}.nuspec")!.Open();
        return (XDocument.Load(stream).Root!.Elements().First(), [.. archive.Entries.Select(static x => x.FullName)]);
    }

    public static string ReadText(string packageId, string file)
    {
        using var archive = ZipFile.OpenRead(Path.Combine(Directory, $"{packageId}.{Version}.nupkg"));
        using var reader = new StreamReader(archive.GetEntry(file)!.Open());
        return reader.ReadToEnd();
    }

    /// <summary>Runs a process and returns its output. A non-zero exit code throws an exception with the process output.</summary>
    public static async Task<string> RunAsync(string workingDirectory, CancellationToken ct, params string[] arguments)
    {
        var start = new ProcessStartInfo("dotnet", arguments)
        {
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };

        // A separate cache guarantees that the packages really come from the local feed.
        start.Environment["NUGET_PACKAGES"] = Path.Combine(workingDirectory, "packages");
        start.Environment["DOTNET_CLI_TELEMETRY_OPTOUT"] = "true";
        start.Environment.Remove("MSBuildSDKsPath");
        using var process = Process.Start(start)!;
        var output = process.StandardOutput.ReadToEndAsync(ct);
        var error = process.StandardError.ReadToEndAsync(ct);
        try
        {
            await process.WaitForExitAsync(ct);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw;
        }

        return process.ExitCode == 0
            ? await output
            : throw new InvalidOperationException($"dotnet {arguments[0]}: exit code {process.ExitCode}\n{await output}\n{await error}");
    }

    private static string FindRepository()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Levante.Keyshift.slnx")))
        {
            directory = directory.Parent;
        }

        return directory!.FullName;
    }
}
