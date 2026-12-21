using System.Buffers;
using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>
/// Ключ данных (DEK), 32 байта в закреплённой памяти. Создаётся только SDK. Обнуляется при освобождении.
/// Все операции потокобезопасны.
/// </summary>
/// <remarks>Провайдер не владеет ключом: он не освобождает его и не хранит после завершения вызова.</remarks>
public sealed class SecretKey : IDisposable
{
    /// <summary>Длина ключа в байтах.</summary>
    public const int Size = 32;

    private readonly Lock _gate = new();
    private readonly byte[] _buffer = GC.AllocateArray<byte>(Size, pinned: true);
    private bool _hasValue;
    private bool _isDisposed;

    private SecretKey()
    {
    }

    /// <summary>Записан ли ключ.</summary>
    public bool HasValue
    {
        get
        {
            lock (_gate)
            {
                return _hasValue;
            }
        }
    }

    /// <summary>Передаёт байты ключа обратному вызову. Срез действителен только внутри вызова.</summary>
    /// <typeparam name="TState">Тип состояния.</typeparam>
    /// <param name="state">Состояние для обратного вызова, чтобы не создавать замыкание.</param>
    /// <param name="action">Действие. Не должно вызывать другие методы этого ключа.</param>
    /// <exception cref="ObjectDisposedException">Ключ освобождён.</exception>
    /// <exception cref="InvalidOperationException">Ключ ещё не записан.</exception>
    public void Read<TState>(TState state, ReadOnlySpanAction<byte, TState> action)
        where TState : allows ref struct
    {
        ArgumentNullException.ThrowIfNull(action);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (!_hasValue)
            {
                throw new InvalidOperationException("LKS5101: ключ данных ещё не записан.");
            }

            action(_buffer, state);
        }
    }

    /// <summary>Записывает раскрытый ключ. Вызывается провайдером один раз.</summary>
    /// <param name="value">Ровно 32 байта. Очистка источника остаётся за вызывающим кодом.</param>
    /// <exception cref="ArgumentException">Длина отличается от 32 байт.</exception>
    /// <exception cref="ObjectDisposedException">Ключ освобождён.</exception>
    /// <exception cref="InvalidOperationException">Ключ уже записан.</exception>
    public void Import(ReadOnlySpan<byte> value)
    {
        if (value.Length != Size)
        {
            throw new ArgumentException("LKS5102: ключ данных должен занимать ровно 32 байта.", nameof(value));
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (_hasValue)
            {
                throw new InvalidOperationException("LKS5103: ключ данных уже записан.");
            }

            value.CopyTo(_buffer);
            _hasValue = true;
        }
    }

    /// <summary>Обнуляет ключ.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            CryptographicOperations.ZeroMemory(_buffer);
            _hasValue = false;
            _isDisposed = true;
        }
    }

    /// <summary>Создаёт пустой ключ для заполнения провайдером.</summary>
    internal static SecretKey CreateEmpty() => new();

    /// <summary>Создаёт случайный ключ.</summary>
    internal static SecretKey Generate()
    {
        var key = new SecretKey();
        RandomNumberGenerator.Fill(key._buffer);
        key._hasValue = true;
        return key;
    }

    /// <summary>Даёт тестам доступ к буферу для проверки очистки.</summary>
    internal ReadOnlySpan<byte> DangerousGetBuffer() => _buffer;
}
