using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>Расшифрованные данные. Буфер обнуляется при освобождении.</summary>
/// <remarks>
/// Не сохраняйте <see cref="Memory"/> и <see cref="Span"/> дольше самого объекта: после освобождения они указывают
/// на нули. Массив не берётся из общего пула, поэтому чужих данных в нём не окажется.
/// </remarks>
public sealed class SensitiveBuffer : IDisposable
{
    private readonly byte[] _buffer;
    private volatile bool _isDisposed;

    internal SensitiveBuffer(int length)
    {
        // Закреплённый массив сборщик мусора не перемещает, поэтому не остаётся неочищенных копий.
        _buffer = length == 0 ? [] : GC.AllocateUninitializedArray<byte>(length, pinned: true);
    }

    /// <summary>Длина данных в байтах.</summary>
    public int Length => _buffer.Length;

    /// <summary>Данные.</summary>
    /// <exception cref="ObjectDisposedException">Буфер освобождён.</exception>
    public ReadOnlyMemory<byte> Memory => GetBuffer();

    /// <inheritdoc cref="Memory"/>
    public ReadOnlySpan<byte> Span => GetBuffer();

    internal Span<byte> WritableSpan => GetBuffer();

    /// <summary>Обнуляет данные.</summary>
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
