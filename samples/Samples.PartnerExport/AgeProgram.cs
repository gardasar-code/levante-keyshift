using System.ComponentModel;
using System.Diagnostics;
using System.Security.Cryptography;

namespace Levante.Keyshift.Samples.PartnerExport;

/// <summary>The original <c>age</c> of the pinned version.</summary>
internal sealed class AgeProgram
{
    private readonly string _path;

    private AgeProgram(string path) => _path = path;

    /// <summary>
    /// Checks the program before the first record is decrypted. Its folder must be writable only by the administrator, or it can be
    /// replaced after the check.
    /// </summary>
    /// <param name="path">Full path: the program is not searched for in <c>PATH</c>.</param>
    /// <param name="sha256">SHA-256 of the program itself, not of the downloaded archive.</param>
    /// <exception cref="AgeException">The program is missing or is another one.</exception>
    public static AgeProgram Open(string path, string sha256)
    {
        if (!Path.IsPathFullyQualified(path) || !File.Exists(path))
        {
            throw new AgeException("There is no age program at the given full path.");
        }

        using var file = File.OpenRead(path);
        return string.Equals(Convert.ToHexStringLower(SHA256.HashData(file)), sha256, StringComparison.OrdinalIgnoreCase)
            ? new AgeProgram(path)
            : throw new AgeException("The age program is not the pinned one.");
    }

    /// <summary>Starts encryption from stdin to stdout. The arguments are visible to other users, so they have only the public key.</summary>
    public Process StartEncryption(PartnerRecipient recipient)
    {
        var start = new ProcessStartInfo(_path, ["--encrypt", "--recipient", recipient.Value])
        {
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };

        // A second line of defense: age 1.4.0 itself refuses a key that is not post-quantum.
        start.Environment["AGE_PQC_REQUIRED"] = "ALLOW_ONLY_DECRYPT";
        try
        {
            return Process.Start(start)!;
        }
        catch (Win32Exception exception)
        {
            throw new AgeException("The age program does not start.", exception);
        }
    }
}
