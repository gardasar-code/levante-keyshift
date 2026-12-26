namespace Levante.Keyshift.Samples.CustomAdapter;

/// <summary>Options of the sample adapter. Not for production: see <see cref="LocalFileKeyWrappingProvider"/>.</summary>
public sealed class LocalFileKmsOptions
{
    /// <summary>Full path of the key file. <see cref="LocalKeyFile.AddKeyVersion"/> creates it.</summary>
    public string KeysFile { get; set; } = string.Empty;

    /// <summary>
    /// Logical names of the keys that policies may use. The list is known without reading the file, so a policy with a wrong name is
    /// rejected at startup.
    /// </summary>
    public IList<string> KeyIds { get; } = [];
}
