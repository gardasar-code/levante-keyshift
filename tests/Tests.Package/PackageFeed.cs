using System.Diagnostics;
using System.IO.Compression;
using System.Text;
using System.Xml.Linq;

namespace Levante.Keyshift.Tests.Package;

/// <summary>Собранные пакеты в каталоге <c>artifacts</c>. Перед тестами нужен <c>dotnet pack</c>.</summary>
internal static class PackageFeed
{
    public static string Directory { get; } = FindArtifacts();

    /// <summary>Версия последней сборки.</summary>
    public static string Version { get; } = System.IO.Directory
        .GetFiles(Directory, "Levante.Keyshift.Abstractions.*.nupkg")
        .OrderByDescending(File.GetLastWriteTimeUtc)
        .Select(static x => Path.GetFileNameWithoutExtension(x)["Levante.Keyshift.Abstractions.".Length..])
        .FirstOrDefault()
        ?? throw new InvalidOperationException("Нет пакетов. Выполните: dotnet pack Levante.Keyshift.slnx -c Release -o artifacts");

    public static (XElement Metadata, string[] Files) Open(string packageId)
    {
        using var archive = ZipFile.OpenRead(Path.Combine(Directory, $"{packageId}.{Version}.nupkg"));
        using var stream = archive.GetEntry($"{packageId}.nuspec")!.Open();
        return (XDocument.Load(stream).Root!.Elements().First(), [.. archive.Entries.Select(static x => x.FullName)]);
    }

    /// <summary>Запускает процесс и возвращает вывод. Ненулевой код — исключение с выводом процесса.</summary>
    public static async Task<string> RunAsync(string workingDirectory, CancellationToken ct, params string[] arguments)
    {
        var start = new ProcessStartInfo("dotnet", arguments)
        {
            WorkingDirectory = workingDirectory,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
        };

        // Отдельный кеш гарантирует, что пакеты действительно взяты из локального feed.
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
            : throw new InvalidOperationException($"dotnet {arguments[0]}: код {process.ExitCode}\n{await output}\n{await error}");
    }

    private static string FindArtifacts()
    {
        var directory = new DirectoryInfo(AppContext.BaseDirectory);
        while (directory is not null && !File.Exists(Path.Combine(directory.FullName, "Levante.Keyshift.slnx")))
        {
            directory = directory.Parent;
        }

        return Path.Combine(directory!.FullName, "artifacts");
    }
}
