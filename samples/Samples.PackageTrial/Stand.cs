using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using Microsoft.Extensions.Configuration;

namespace Levante.Keyshift.Samples.PackageTrial;

/// <summary>What an operator does with the servers during the trial. An application never has these rights.</summary>
internal sealed class Stand(IConfiguration configuration)
{
    /// <summary>JSON with the current write route.</summary>
    public string RouteFile { get; } = Get(configuration, "RouteFile");

    private string VaultContainer { get; } = Get(configuration, "VaultContainer");

    private string VaultTokenFile { get; } = Get(configuration, "VaultTokenFile");

    public static string GetPackageVersion(Type type) =>
        type.Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "unknown";

    /// <summary>The SDK notices the change of the file by itself.</summary>
    public Task SetWriteRouteAsync(string providerId, CancellationToken cancellationToken) => ReplaceAsync(
        RouteFile,
        $$"""{ "Keyshift": { "Policies": [ { "Write": { "ProviderId": "{{providerId}}", "KeyId": "profile-key" } } ] } }""",
        cancellationToken);

    /// <returns>The new version of the key.</returns>
    public async Task<string> RotateKeyAsync(CancellationToken cancellationToken)
    {
        await VaultAsync(cancellationToken, "write", "-f", "transit/keys/profile/rotate");
        return await VaultAsync(cancellationToken, "read", "-field=latest_version", "transit/keys/profile");
    }

    /// <summary>Writes a new token to the file and revokes the old one at once, without giving the application time to notice.</summary>
    public async Task ReplaceTokenAsync(CancellationToken cancellationToken)
    {
        var old = await File.ReadAllTextAsync(VaultTokenFile, cancellationToken);
        var token = await VaultAsync(
            cancellationToken, "token", "create", "-policy=keyshift-app", "-no-default-policy", "-ttl=1h", "-field=token");
        await ReplaceAsync(VaultTokenFile, token, cancellationToken);
        // Through the input: other users of the machine can see the arguments of a process.
        await DockerAsync(cancellationToken, ["exec", "-i", VaultContainer, "vault", "write", "auth/token/revoke", "token=-"], old.Trim());
    }

    /// <summary>The server keeps its connections open but answers nothing.</summary>
    public Task FreezeVaultAsync(CancellationToken cancellationToken) => DockerAsync(cancellationToken, ["pause", VaultContainer]);

    public Task UnfreezeVaultAsync(CancellationToken cancellationToken) => DockerAsync(cancellationToken, ["unpause", VaultContainer]);

    /// <summary>A development server keeps its keys in memory, so after this they do not exist anywhere.</summary>
    public Task DestroyVaultAsync(CancellationToken cancellationToken) => DockerAsync(cancellationToken, ["kill", VaultContainer]);

    private static string Get(IConfiguration configuration, string name) =>
        configuration[name] ?? throw new InvalidOperationException($"Stand:{name} is not set. Run try.sh.");

    /// <summary>The reader sees either the old file or the new one, never a half.</summary>
    private static async Task ReplaceAsync(string path, string content, CancellationToken cancellationToken)
    {
        var temporary = $"{path}.new";
        var options = new FileStreamOptions { Mode = FileMode.Create, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        await using (var writer = new StreamWriter(temporary, options))
        {
            await writer.WriteAsync(content.AsMemory(), cancellationToken);
        }

        File.Move(temporary, path, overwrite: true);
    }

    /// <summary>The container has the token of the administrator, this application does not.</summary>
    private Task<string> VaultAsync(CancellationToken cancellationToken, params string[] arguments) =>
        DockerAsync(cancellationToken, ["exec", VaultContainer, "vault", .. arguments]);

    private static async Task<string> DockerAsync(CancellationToken cancellationToken, string[] arguments, string input = "")
    {
        var start = new ProcessStartInfo("docker", arguments)
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        };
        try
        {
            using var process = Process.Start(start)!;
            var output = process.StandardOutput.ReadToEndAsync(cancellationToken);
            var error = process.StandardError.ReadToEndAsync(cancellationToken);
            await process.StandardInput.WriteAsync(input.AsMemory(), cancellationToken);
            process.StandardInput.Close();
            await process.WaitForExitAsync(cancellationToken);
            return process.ExitCode == 0
                ? (await output).Trim()
                : throw new TrialFailedException($"docker {arguments[0]} failed: {(await error).Trim()}");
        }
        catch (Win32Exception exception)
        {
            throw new TrialFailedException($"docker cannot be started: {exception.Message}");
        }
    }
}

internal sealed class TrialFailedException(string message) : Exception(message);
