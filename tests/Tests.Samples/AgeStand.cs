using System.Diagnostics;
using System.Formats.Tar;
using System.Globalization;
using System.Security.Cryptography;
using System.Text.Json;
using Levante.Keyshift.Samples.PartnerExport;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>
/// A partner with the original age and a storage with encrypted records. The program is copied under its own name, so a test finds
/// the processes that it left behind.
/// </summary>
internal sealed class AgeStand : IDisposable
{
    private static readonly string Suffix = OperatingSystem.IsWindows() ? ".exe" : string.Empty;
    private static readonly Guid Tenant = Guid.NewGuid();

    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-age-");
    private readonly string _name = $"age{Guid.NewGuid():N}"[..12];
    private readonly ServiceProvider _services;
    private string? _script;

    public AgeStand()
    {
        AgePath = Path.Combine(_directory.FullName, _name + Suffix);
        File.Copy(Path.Combine(Tools, "age" + Suffix), AgePath);
        Directory.CreateDirectory(Path.GetDirectoryName(Destination)!);
        _services = new ServiceCollection()
            .AddSingleton<IKeyWrappingProvider>(new InMemoryKeyWrappingProvider("kms").AddKey("key"))
            .AddKeyshift(static x => x.Policies.Add(new PolicyOptions
            {
                Purpose = "document",
                Write = new RouteOptions { ProviderId = "kms", KeyId = "key" },
            }))
            .BuildServiceProvider();
        Encryptor = _services.GetRequiredService<IEnvelopeEncryptor>();
        KeyFile = CreateKey("partner");
    }

    /// <summary>Folder from <c>build/age.sh</c>. On GitHub it is required: a skipped test there would look like a passed one.</summary>
    public static string Tools
    {
        get
        {
            var path = Environment.GetEnvironmentVariable("KEYSHIFT_AGE");
            Assert.SkipWhen(
                string.IsNullOrEmpty(path) && Environment.GetEnvironmentVariable("GITHUB_ACTIONS") != "true",
                "Not verified: set KEYSHIFT_AGE to the folder printed by build/age.sh.");
            Assert.False(string.IsNullOrEmpty(path), "KEYSHIFT_AGE is not set.");
            return path;
        }
    }

    public IEnvelopeEncryptor Encryptor { get; }

    public string AgePath { get; }

    public string KeyFile { get; }

    public string Destination => Path.Combine(_directory.FullName, "out", "export.age");

    public string GetPath(string name) => Path.Combine(_directory.FullName, name);

    public static string GetHash(string path) => Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(path)));

    /// <summary>Creates a private key of the partner and returns its file.</summary>
    public string CreateKey(string name, bool isPostQuantum = true)
    {
        var path = GetPath(name + ".txt");
        Run(Path.Combine(Tools, "age-keygen" + Suffix), $"-pq={(isPostQuantum ? "true" : "false")}", "-o", path);
        return path;
    }

    public string GetPublicKey(string? keyFile = null) =>
        Run(Path.Combine(Tools, "age-keygen" + Suffix), "-y", keyFile ?? KeyFile).Trim();

    public PartnerRecipient CreateRecipient(string? key = null)
    {
        key ??= GetPublicKey();
        return PartnerRecipient.Create(key, PartnerRecipient.GetFingerprint(key));
    }

    public PartnerExporter CreateExporter() => new(Encryptor, AgeProgram.Open(AgePath, GetHash(AgePath)));

    /// <summary>Puts a shell script in the place of age, to see what the exporter does with it.</summary>
    public PartnerExporter CreateExporter(string script)
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Not verified on Windows: the program is replaced with a shell script.");
        var path = _script = GetPath("script");
        File.WriteAllText(path, $"#!/bin/sh\necho $$ > \"$0.pid\"\n{script}\n");
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        }

        return new(Encryptor, AgeProgram.Open(path, GetHash(path)));
    }

    public async Task<ExportRecord> CreateRecordAsync(string name, byte[] content)
    {
        var context = EncryptionContext.Create(Tenant, "document", name);
        return new ExportRecord(
            name, await Encryptor.EncryptAsync(content, context, TestContext.Current.CancellationToken), context);
    }

    /// <summary>What the partner does: decrypts into a file and uses it only after the exit code 0.</summary>
    public (int ExitCode, byte[] Archive) Decrypt(string path, string? keyFile = null)
    {
        var output = GetPath($"{Guid.NewGuid():N}.tar");
        using var process = Start(Path.Combine(Tools, "age" + Suffix), "-d", "-i", keyFile ?? KeyFile, "-o", output, path);
        process.StandardError.ReadToEnd();
        process.WaitForExit();
        return (process.ExitCode, File.Exists(output) ? File.ReadAllBytes(output) : []);
    }

    public static (List<KeyValuePair<string, byte[]>> Records, ExportManifest Manifest) ReadArchive(byte[] archive)
    {
        List<KeyValuePair<string, byte[]>> files = [];
        using var reader = new TarReader(new MemoryStream(archive));
        while (reader.GetNextEntry() is { } entry)
        {
            using var content = new MemoryStream();
            entry.DataStream?.CopyTo(content);
            files.Add(new(entry.Name, content.ToArray()));
        }

        Assert.Equal(ExportManifest.FileName, files[^1].Key);
        var manifest = JsonSerializer.Deserialize<ExportManifest>(files[^1].Value, JsonSerializerOptions.Web)!;
        files.RemoveAt(files.Count - 1);
        return (files, manifest);
    }

    /// <summary>Neither the export, nor a temporary file, nor a process.</summary>
    public void AssertNothingIsLeft()
    {
        Assert.Empty(Directory.GetFileSystemEntries(Path.GetDirectoryName(Destination)!));

        // The exporter has already waited for the exit, but Windows lists a killed program for a moment after it.
        if (OperatingSystem.IsWindows())
        {
            SpinWait.SpinUntil(() => Process.GetProcessesByName(_name).Length == 0, TimeSpan.FromSeconds(5));
        }

        Assert.Empty(Process.GetProcessesByName(_name));
        if (_script is not null)
        {
            var id = int.Parse(File.ReadAllText(_script + ".pid"), CultureInfo.InvariantCulture);
            Assert.Throws<ArgumentException>(() => Process.GetProcessById(id));
        }
    }

    public void Dispose()
    {
        _services.Dispose();

        // Windows holds the file of a killed program for a moment after its exit.
        for (var attempt = 1; ; attempt++)
        {
            try
            {
                _directory.Delete(recursive: true);
                return;
            }
            catch (Exception exception) when (attempt < 50 && exception is (UnauthorizedAccessException or IOException))
            {
                Thread.Sleep(100);
            }
        }
    }

    public static Process Start(string program, params string[] arguments) => Process.Start(
        new ProcessStartInfo(program, arguments) { RedirectStandardOutput = true, RedirectStandardError = true })!;

    private static string Run(string program, params string[] arguments)
    {
        using var process = Start(program, arguments);
        var errors = process.StandardError.ReadToEndAsync();
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();
        Assert.True(process.ExitCode == 0, errors.GetAwaiter().GetResult());
        return output;
    }
}
