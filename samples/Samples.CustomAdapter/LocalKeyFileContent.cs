using System.Buffers;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Levante.Keyshift.Samples.CustomAdapter;

/// <summary>Content of the key file for one operation. Owns the buffer and zeroes it on disposal.</summary>
/// <param name="buffer">Content of the file. Not parsed into strings: a string cannot be zeroed.</param>
internal sealed class LocalKeyFileContent(byte[] buffer) : IDisposable
{
    public const int KeySize = 32;
    public const int TagSize = 16;

    /// <summary>Returns the latest version of the key, or 0 when there is no such key.</summary>
    /// <exception cref="InvalidDataException">The file is damaged.</exception>
    public int GetLatestVersion(string keyId)
    {
        var latest = 0;
        ReadOnlySpan<byte> rest = buffer;
        while (!rest.IsEmpty)
        {
            var line = ReadLine(ref rest);
            if (Ascii.Equals(line.Name, keyId))
            {
                // Growing versions also rule out two different keys under one number.
                latest = line.Version > latest ? line.Version : throw Damaged();
            }
        }

        return latest;
    }

    /// <summary>Creates the cipher of a key version, or returns <see langword="null"/> when there is no such version.</summary>
    /// <exception cref="InvalidDataException">The file is damaged.</exception>
    public AesGcm? CreateCipher(string keyId, int version)
    {
        ReadOnlySpan<byte> rest = buffer;
        while (!rest.IsEmpty)
        {
            var line = ReadLine(ref rest);
            if (line.Version == version && Ascii.Equals(line.Name, keyId))
            {
                return CreateCipher(line.Digits);
            }
        }

        return null;
    }

    public void Dispose() => CryptographicOperations.ZeroMemory(buffer);

    private static AesGcm CreateCipher(ReadOnlySpan<byte> digits)
    {
        Span<byte> key = stackalloc byte[KeySize];
        try
        {
            return Convert.FromHexString(digits, key, out _, out _) == OperationStatus.Done
                ? new AesGcm(key, TagSize)
                : throw Damaged();
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    private static Line ReadLine(ref ReadOnlySpan<byte> rest)
    {
        var end = rest.IndexOf((byte)'\n');
        var line = end < 0 ? throw Damaged() : rest[..end];
        rest = rest[(end + 1)..];

        var first = line.IndexOf((byte)':');
        var last = line.LastIndexOf((byte)':');
        return first > 0 && last > first && line.Length - last - 1 == KeySize * 2
            && int.TryParse(line[(first + 1)..last], NumberStyles.None, CultureInfo.InvariantCulture, out var version)
                ? new Line(line[..first], version, line[(last + 1)..])
                : throw Damaged();
    }

    /// <summary>Quotes nothing from the file: the damaged part may be a key.</summary>
    private static InvalidDataException Damaged() => new("The key file is damaged.");

    private readonly ref struct Line(ReadOnlySpan<byte> name, int version, ReadOnlySpan<byte> digits)
    {
        public ReadOnlySpan<byte> Name { get; } = name;

        public int Version { get; } = version;

        public ReadOnlySpan<byte> Digits { get; } = digits;
    }
}
