using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift.Vault.StrictTls;

/// <summary>TLS of one Transit provider. There is no "preferred" mode: it would hide a fallback.</summary>
[Experimental(StrictTlsDiagnostics.ExperimentalId)]
public enum VaultTlsMode
{
    /// <summary>TLS of the platform, which chooses the key exchange group. The same as without this package.</summary>
    SystemDefault = 0,

    /// <summary>
    /// TLS 1.3 with the <c>X25519MLKEM768</c> group. A server without the group is refused before the token is sent.
    /// </summary>
    RequireX25519MLKEM768 = 1,
}
