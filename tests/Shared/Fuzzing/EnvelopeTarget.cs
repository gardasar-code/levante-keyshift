using Levante.Keyshift.Format;
using Levante.Keyshift.Wire.V1;

namespace Levante.Keyshift.Tests.Fuzzing;

/// <summary>
/// Envelope parsing. Any input is either rejected with <see cref="EnvelopeFormatException"/> or read exactly as the
/// reference protobuf codec reads it.
/// </summary>
internal static class EnvelopeTarget
{
    public static void Run(ReadOnlySpan<byte> input)
    {
        EnvelopeLayout layout;
        try
        {
            layout = EnvelopeReader.Read(input);
        }
        catch (EnvelopeFormatException)
        {
            return;
        }

        FuzzInvariantException.ThrowIf(!EnvelopeFormat.IsEnvelope(input), "an envelope without the signature is accepted");

        var expected = Envelope.Parser.ParseFrom(input[EnvelopeFormat.Prefix.Length..]);
        FuzzInvariantException.ThrowIf(expected.FormatVersion != EnvelopeFormat.FormatVersion, "format version differs");
        FuzzInvariantException.ThrowIf(expected.AlgorithmId != layout.AlgorithmId, "algorithm differs");
        FuzzInvariantException.ThrowIf(
            expected.ProviderId != System.Text.Encoding.ASCII.GetString(input[layout.ProviderId]), "provider differs");
        FuzzInvariantException.ThrowIf(
            expected.KeyId != System.Text.Encoding.ASCII.GetString(input[layout.KeyId]), "key differs");
        Compare(input, layout.WrappedKey, expected.WrappedDek.Span, "wrapped key differs");
        Compare(input, layout.Nonce, expected.Nonce.Span, "nonce differs");
        Compare(input, layout.Ciphertext, expected.Ciphertext.Span, "ciphertext differs");
        Compare(input, layout.Tag, expected.Tag.Span, "tag differs");
        Compare(input, layout.Commitment, expected.KeyCommitment.Span, "commitment differs");

        FuzzInvariantException.ThrowIf(
            input[layout.Nonce].Length != EnvelopeFormat.NonceSize
            || input[layout.Tag].Length != EnvelopeFormat.TagSize
            || input[layout.Commitment].Length != EnvelopeFormat.CommitmentSize
            || input[layout.WrappedKey].Length is 0 or > EnvelopeFormat.MaxWrappedKeySize
            || !EnvelopeFormat.IsValidId(input[layout.ProviderId])
            || !EnvelopeFormat.IsValidId(input[layout.KeyId]),
            "a field outside its limits is accepted");
    }

    private static void Compare(ReadOnlySpan<byte> input, Range range, ReadOnlySpan<byte> expected, string message) =>
        FuzzInvariantException.ThrowIf(!input[range].SequenceEqual(expected), message);
}
