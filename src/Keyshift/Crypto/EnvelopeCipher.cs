using System.Diagnostics;
using System.Security.Cryptography;
using Levante.Keyshift.Format;

namespace Levante.Keyshift.Crypto;

/// <summary>Data cipher and key commitment over a laid-out envelope. The layout names the algorithm.</summary>
internal static class EnvelopeCipher
{
    // The property of .NET is not enough: with OpenSSL in FIPS mode it is true, but encryption fails.
    private static readonly Lazy<bool> IsChaCha20Working = new(static () =>
    {
        if (!ChaCha20Poly1305.IsSupported)
        {
            return false;
        }

        try
        {
            Span<byte> output = stackalloc byte[EnvelopeFormat.TagSize];
            using var chacha = new ChaCha20Poly1305(new byte[SecretKey.Size]);
            chacha.Encrypt(new byte[EnvelopeFormat.NonceSize], [], [], output);
            return true;
        }
        catch (CryptographicException)
        {
            return false;
        }
    });

    /// <summary>Whether records with this algorithm can be written and read on this platform.</summary>
    public static bool IsSupported(int algorithmId) => algorithmId switch
    {
        EnvelopeFormat.Aes256Gcm => AesGcm.IsSupported,
        EnvelopeFormat.ChaCha20Poly1305 => IsChaCha20Working.Value,
        _ => false,
    };

    /// <summary>Generates a nonce, encrypts the data directly into the envelope, and writes the tag and commitment.</summary>
    public static void Seal(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> plaintext, Span<byte> envelope, EnvelopeLayout layout)
    {
        RandomNumberGenerator.Fill(envelope[layout.Nonce]);
        SealWithExistingNonce(key, associatedData, plaintext, envelope, layout);
    }

    /// <summary>Verifies the commitment and the tag and decrypts the data.</summary>
    /// <param name="key">Unwrapped DEK.</param>
    /// <param name="associatedData">Expected context.</param>
    /// <param name="envelope">Envelope.</param>
    /// <param name="layout">Envelope layout.</param>
    /// <param name="plaintext">Buffer of ciphertext length. Zeroed on failure.</param>
    /// <exception cref="EnvelopeAuthenticationException">Verification failed.</exception>
    public static void Open(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> envelope, EnvelopeLayout layout, Span<byte> plaintext)
    {
        var operation = new OpenOperation(associatedData, envelope, layout, plaintext);
        key.Read(operation, static (dek, state) =>
        {
            Span<byte> expected = stackalloc byte[EnvelopeFormat.CommitmentSize];
            HMACSHA256.HashData(dek, state.AssociatedData.CommitmentInput, expected);
            if (!CryptographicOperations.FixedTimeEquals(expected, state.Envelope[state.Layout.Commitment]))
            {
                throw Failed();
            }

            try
            {
                Decrypt(dek, state);
            }
            catch (AuthenticationTagMismatchException)
            {
                CryptographicOperations.ZeroMemory(state.Plaintext);
                throw Failed();
            }
        });
    }

    /// <summary>Checks that the envelope was created with this key and context. The data itself is not verified.</summary>
    public static bool IsCommitted(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> envelope, EnvelopeLayout layout)
    {
        Span<byte> expected = stackalloc byte[EnvelopeFormat.CommitmentSize];
        key.Read(new CommitmentOperation(associatedData, expected), static (dek, state) =>
            HMACSHA256.HashData(dek, state.AssociatedData.CommitmentInput, state.Destination));
        return CryptographicOperations.FixedTimeEquals(expected, envelope[layout.Commitment]);
    }

    /// <summary>Encrypts with a nonce already written to the envelope. Called directly only for known-answer tests.</summary>
    internal static void SealWithExistingNonce(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> plaintext, Span<byte> envelope, EnvelopeLayout layout)
    {
        var operation = new SealOperation(associatedData, plaintext, envelope, layout);
        key.Read(operation, static (dek, state) =>
        {
            Encrypt(dek, state);
            HMACSHA256.HashData(dek, state.AssociatedData.CommitmentInput, state.Envelope[state.Layout.Commitment]);
        });
    }

    private static void Encrypt(ReadOnlySpan<byte> dek, SealOperation state)
    {
        var nonce = state.Envelope[state.Layout.Nonce];
        var ciphertext = state.Envelope[state.Layout.Ciphertext];
        var tag = state.Envelope[state.Layout.Tag];
        switch (state.Layout.AlgorithmId)
        {
            case EnvelopeFormat.Aes256Gcm:
                using (var aes = new AesGcm(dek, EnvelopeFormat.TagSize))
                {
                    aes.Encrypt(nonce, state.Plaintext, ciphertext, tag, state.AssociatedData.Aad);
                }

                break;
            case EnvelopeFormat.ChaCha20Poly1305:
                using (var chacha = new ChaCha20Poly1305(dek))
                {
                    chacha.Encrypt(nonce, state.Plaintext, ciphertext, tag, state.AssociatedData.Aad);
                }

                break;
            default:
                throw UnknownAlgorithm();
        }
    }

    private static void Decrypt(ReadOnlySpan<byte> dek, OpenOperation state)
    {
        var nonce = state.Envelope[state.Layout.Nonce];
        var ciphertext = state.Envelope[state.Layout.Ciphertext];
        var tag = state.Envelope[state.Layout.Tag];
        switch (state.Layout.AlgorithmId)
        {
            case EnvelopeFormat.Aes256Gcm:
                using (var aes = new AesGcm(dek, EnvelopeFormat.TagSize))
                {
                    aes.Decrypt(nonce, ciphertext, tag, state.Plaintext, state.AssociatedData.Aad);
                }

                break;
            case EnvelopeFormat.ChaCha20Poly1305:
                using (var chacha = new ChaCha20Poly1305(dek))
                {
                    chacha.Decrypt(nonce, ciphertext, tag, state.Plaintext, state.AssociatedData.Aad);
                }

                break;
            default:
                throw UnknownAlgorithm();
        }
    }

    // The reader and the policy let only known algorithms through.
    private static UnreachableException UnknownAlgorithm() => new("The data algorithm is unknown.");

    // The reason is deliberately not specified: the same response for a wrong key, a wrong context, and corruption.
    private static EnvelopeAuthenticationException Failed() =>
        new("authentication failed: the data was modified, or the context or key does not match the envelope.");

    private readonly ref struct SealOperation(
        AssociatedData associatedData, ReadOnlySpan<byte> plaintext, Span<byte> envelope, EnvelopeLayout layout)
    {
        public readonly AssociatedData AssociatedData = associatedData;
        public readonly ReadOnlySpan<byte> Plaintext = plaintext;
        public readonly Span<byte> Envelope = envelope;
        public readonly EnvelopeLayout Layout = layout;
    }

    private readonly ref struct CommitmentOperation(AssociatedData associatedData, Span<byte> destination)
    {
        public readonly AssociatedData AssociatedData = associatedData;
        public readonly Span<byte> Destination = destination;
    }

    private readonly ref struct OpenOperation(
        AssociatedData associatedData, ReadOnlySpan<byte> envelope, EnvelopeLayout layout, Span<byte> plaintext)
    {
        public readonly AssociatedData AssociatedData = associatedData;
        public readonly ReadOnlySpan<byte> Envelope = envelope;
        public readonly EnvelopeLayout Layout = layout;
        public readonly Span<byte> Plaintext = plaintext;
    }
}
