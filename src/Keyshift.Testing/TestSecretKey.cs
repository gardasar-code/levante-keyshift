namespace Levante.Keyshift.Testing;

/// <summary>
/// Creates data keys for tests that call <see cref="IKeyWrappingProvider.WrapAsync"/> and
/// <see cref="IKeyWrappingProvider.UnwrapAsync"/> of an adapter directly. Not for production: there only the core creates data keys.
/// </summary>
public static class TestSecretKey
{
    /// <summary>Creates a random key to wrap.</summary>
    /// <returns>A key that the caller disposes.</returns>
    public static SecretKey Generate() => SecretKey.Generate();

    /// <summary>Creates a key with a known value, for example to compare a wrapped key with a test vector.</summary>
    /// <param name="value">Exactly 32 bytes. They are copied.</param>
    /// <returns>A key that the caller disposes.</returns>
    /// <exception cref="ArgumentException">The length is not 32 bytes.</exception>
    public static SecretKey Create(ReadOnlySpan<byte> value)
    {
        var key = SecretKey.CreateEmpty();
        try
        {
            key.Import(value);
            return key;
        }
        catch
        {
            key.Dispose();
            throw;
        }
    }

    /// <summary>Creates an empty key for the adapter to fill during an unwrap.</summary>
    /// <returns>A key that the caller disposes.</returns>
    public static SecretKey CreateEmpty() => SecretKey.CreateEmpty();
}
