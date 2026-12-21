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
        // Массив намеренно не закреплён: закреплённая куча освобождается только полной сборкой мусора, и частые чтения
        // вызывали бы её постоянно. Копия, оставшаяся после перемещения, указана в ограничениях.
        _buffer = length == 0 ? [] : GC.AllocateUninitializedArray<byte>(length);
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
