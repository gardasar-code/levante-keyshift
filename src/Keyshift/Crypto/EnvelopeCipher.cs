using System.Security.Cryptography;
using Levante.Keyshift.Format;

namespace Levante.Keyshift.Crypto;

/// <summary>AES-256-GCM и key commitment поверх размеченного контейнера.</summary>
internal static class EnvelopeCipher
{
    /// <summary>Создаёт nonce, шифрует данные прямо в контейнер и записывает тег и commitment.</summary>
    public static void Seal(
        SecretKey key, AssociatedData associatedData, ReadOnlySpan<byte> plaintext, Span<byte> envelope, EnvelopeLayout layout)
    {
        RandomNumberGenerator.Fill(envelope[layout.Nonce]);
        SealWithExistingNonce(key, associatedData, plaintext, envelope, layout);
    }

    /// <summary>Проверяет commitment и тег и расшифровывает данные.</summary>
    /// <param name="key">Раскрытый DEK.</param>
    /// <param name="associatedData">Ожидаемый контекст.</param>
    /// <param name="envelope">Контейнер.</param>
    /// <param name="layout">Разметка контейнера.</param>
    /// <param name="plaintext">Буфер длины шифротекста. При отказе обнуляется.</param>
    /// <exception cref="EnvelopeAuthenticationException">Проверка не пройдена.</exception>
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

    /// <summary>Шифрует с nonce, уже записанным в контейнер. Напрямую вызывается только при сверке с эталоном.</summary>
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

    // Причина намеренно не уточняется: одинаковый ответ на неверный ключ, контекст и повреждение.
    private static EnvelopeAuthenticationException Failed() =>
        new("проверка подлинности не пройдена: данные изменены либо контекст или ключ не соответствуют контейнеру.");

    private readonly ref struct SealOperation(
        AssociatedData associatedData, ReadOnlySpan<byte> plaintext, Span<byte> envelope, EnvelopeLayout layout)
    {
        public readonly AssociatedData AssociatedData = associatedData;
        public readonly ReadOnlySpan<byte> Plaintext = plaintext;
        public readonly Span<byte> Envelope = envelope;
        public readonly EnvelopeLayout Layout = layout;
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
