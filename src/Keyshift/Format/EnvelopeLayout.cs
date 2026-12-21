namespace Levante.Keyshift.Format;

/// <summary>
/// Положение полей в проверенном контейнере. Хранит только смещения, поэтому может пережить <c>await</c> и не
/// копирует данные.
/// </summary>
internal readonly record struct EnvelopeLayout(
    int AlgorithmId,
    Range ProviderId,
    Range KeyId,
    Range WrappedKey,
    Range Nonce,
    Range Ciphertext,
    Range Tag,
    Range Commitment);
