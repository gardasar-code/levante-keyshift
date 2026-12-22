namespace Levante.Keyshift.Format;

/// <summary>
/// Field positions in a validated envelope. Stores only offsets, so it can survive an <c>await</c> and does not
/// copy data.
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
