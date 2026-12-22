using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>Decrypted data. The buffer is zeroed on dispose.</summary>
/// <remarks>
/// Do not keep <see cref="Memory"/> and <see cref="Span"/> longer than the object itself: after dispose they point
/// to zeros. The array is not taken from the shared pool, so it cannot contain someone else's data.
/// </remarks>
public sealed class SensitiveBuffer : IDisposable
{
    private readonly byte[] _buffer;
    private volatile bool _isDisposed;

    internal SensitiveBuffer(int length)
    {
        // The array is deliberately not pinned: the pinned heap is freed only by a full garbage collection, and frequent
        // reads would trigger it constantly. The copy left behind after relocation is listed in the limitations.
        _buffer = length == 0 ? [] : GC.AllocateUninitializedArray<byte>(length);
    }

    /// <summary>Data length in bytes.</summary>
    public int Length => _buffer.Length;

    /// <summary>Data.</summary>
    /// <exception cref="ObjectDisposedException">The buffer is disposed.</exception>
    public ReadOnlyMemory<byte> Memory => GetBuffer();

    /// <inheritdoc cref="Memory"/>
    public ReadOnlySpan<byte> Span => GetBuffer();

    internal Span<byte> WritableSpan => GetBuffer();

    /// <summary>Zeroes the data.</summary>
    public void Dispose()
    {
        _isDisposed = true;
        CryptographicOperations.ZeroMemory(_buffer);
    }

    private byte[] GetBuffer()
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        return _buffer;
    }
}
