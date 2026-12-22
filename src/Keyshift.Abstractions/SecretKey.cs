using System.Buffers;
using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>
/// Data key (DEK), 32 bytes in pinned memory. Created only by the SDK. Zeroed on disposal.
/// All operations are thread-safe.
/// </summary>
/// <remarks>The provider does not own the key: it does not dispose it or keep it after the call completes.</remarks>
public sealed class SecretKey : IDisposable
{
    /// <summary>Key length in bytes.</summary>
    public const int Size = 32;

    private readonly Lock _gate = new();
    private readonly byte[] _buffer = GC.AllocateArray<byte>(Size, pinned: true);
    private bool _hasValue;
    private bool _isDisposed;

    private SecretKey()
    {
    }

    /// <summary>Whether the key has been written.</summary>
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

    /// <summary>Passes the key bytes to a callback. The span is valid only within the call.</summary>
    /// <typeparam name="TState">State type.</typeparam>
    /// <param name="state">State for the callback, to avoid creating a closure.</param>
    /// <param name="action">Action. Must not call other methods of this key.</param>
    /// <exception cref="ObjectDisposedException">The key is disposed.</exception>
    /// <exception cref="InvalidOperationException">The key has not been written yet.</exception>
    public void Read<TState>(TState state, ReadOnlySpanAction<byte, TState> action)
        where TState : allows ref struct
    {
        ArgumentNullException.ThrowIfNull(action);
        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (!_hasValue)
            {
                throw new InvalidOperationException("LKS5101: the data key has not been written yet.");
            }

            action(_buffer, state);
        }
    }

    /// <summary>Writes the unwrapped key. Called by the provider once.</summary>
    /// <param name="value">Exactly 32 bytes. Clearing the source is up to the caller.</param>
    /// <exception cref="ArgumentException">The length is not 32 bytes.</exception>
    /// <exception cref="ObjectDisposedException">The key is disposed.</exception>
    /// <exception cref="InvalidOperationException">The key has already been written.</exception>
    public void Import(ReadOnlySpan<byte> value)
    {
        if (value.Length != Size)
        {
            throw new ArgumentException("LKS5102: the data key must be exactly 32 bytes.", nameof(value));
        }

        lock (_gate)
        {
            ObjectDisposedException.ThrowIf(_isDisposed, this);
            if (_hasValue)
            {
                throw new InvalidOperationException("LKS5103: the data key has already been written.");
            }

            value.CopyTo(_buffer);
            _hasValue = true;
        }
    }

    /// <summary>Zeroes the key.</summary>
    public void Dispose()
    {
        lock (_gate)
        {
            CryptographicOperations.ZeroMemory(_buffer);
            _hasValue = false;
            _isDisposed = true;
        }
    }

    /// <summary>Creates an empty key for the provider to fill.</summary>
    internal static SecretKey CreateEmpty() => new();

    /// <summary>Creates a random key.</summary>
    internal static SecretKey Generate()
    {
        var key = new SecretKey();
        RandomNumberGenerator.Fill(key._buffer);
        key._hasValue = true;
        return key;
    }

    /// <summary>Gives tests access to the buffer to verify clearing.</summary>
    internal ReadOnlySpan<byte> DangerousGetBuffer() => _buffer;
}
