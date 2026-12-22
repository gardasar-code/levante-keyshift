using System.Security.Cryptography;
using Levante.Keyshift.Format;

namespace Levante.Keyshift.Crypto;

/// <summary>AES-256-GCM and key commitment over a laid-out envelope.</summary>
internal static class EnvelopeCipher
{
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
                using var aes = new AesGcm(dek, EnvelopeFormat.TagSize);
                aes.Decrypt(
                    state.Envelope[state.Layout.Nonce],
                    state.Envelope[state.Layout.Ciphertext],
                    state.Envelope[state.Layout.Tag],
                    state.Plaintext,
                    state.AssociatedData.Aad);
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
            using var aes = new AesGcm(dek, EnvelopeFormat.TagSize);
            aes.Encrypt(
                state.Envelope[state.Layout.Nonce],
                state.Plaintext,
                state.Envelope[state.Layout.Ciphertext],
                state.Envelope[state.Layout.Tag],
                state.AssociatedData.Aad);
            HMACSHA256.HashData(dek, state.AssociatedData.CommitmentInput, state.Envelope[state.Layout.Commitment]);
        });
    }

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
