using Levante.Keyshift.Tests.Fuzzing;

namespace Levante.Keyshift.Tests.Unit.Core.Format;

/// <summary>A repeatable run of the fuzzing target.</summary>
public sealed class EnvelopeFuzzTests
{
    [Fact]
    public void Should_Reject_Or_Match_Reference_When_Envelope_Is_Mutated()
    {
        byte[][] seeds = [.. TestVector.Current.Samples.Concat(TestVector.ChaCha20.Samples).Concat(TestVector.Legacy.Samples).Select(static x => x.Envelope)];

        foreach (var input in Mutator.Mutate(seeds, count: 50_000, randomSeed: 1))
        {
            var error = Record.Exception(() => EnvelopeTarget.Run(input));

            Assert.True(error is null, $"{Convert.ToHexString(input)}: {error}");
        }
    }
}
