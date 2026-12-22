using System.Text;
using Levante.Keyshift.Tests.Fuzzing;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>Findings of the fuzzer and a repeatable run of its target.</summary>
public sealed class TransitJsonFuzzTests
{
    private const string LoneSurrogate = "\\ud800";
    private const string InvalidUtf8 = "\u00ff";

    [Theory]
    [InlineData(LoneSurrogate)]
    [InlineData(InvalidUtf8)]
    public void Should_Reject_Ciphertext_When_Text_Is_Not_Valid_Unicode(string text)
    {
        var body = Encoding.Latin1.GetBytes($$$"""{"data":{"ciphertext":"vault:v1:{{{text}}}"}}""");

        var error = Assert.Throws<KeyProviderException>(() => TransitJson.ReadCiphertext(body));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
        Assert.Null(error.InnerException);
    }

    [Theory]
    [InlineData(LoneSurrogate)]
    [InlineData("\\u0041" + InvalidUtf8)]
    public void Should_Reject_Plaintext_When_Text_Is_Not_Valid_Unicode(string text)
    {
        var body = Encoding.Latin1.GetBytes($$$"""{"data":{"plaintext":"{{{new string('A', 43)}}}{{{text}}}"}}""");
        var key = new byte[TransitJson.DataKeySize];

        var error = Assert.Throws<KeyProviderException>(() => TransitJson.ReadPlaintext(body, key));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
        Assert.Null(error.InnerException);
        Assert.All(key, static x => Assert.Equal(0, x));
    }

    [Fact]
    public void Should_Reject_Response_When_Property_Name_Has_Lone_Surrogate()
    {
        var body = Encoding.Latin1.GetBytes("""{"d\uddddta":{"ciphertext":"vault:v1:AAAA"}}""");

        var error = Assert.Throws<KeyProviderException>(() => TransitJson.ReadCiphertext(body));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
    }

    [Fact]
    public void Should_Reject_Or_Match_Reference_When_Response_Is_Mutated()
    {
        foreach (var input in Mutator.Mutate(TransitTarget.Seeds, count: 50_000, randomSeed: 1))
        {
            var error = Record.Exception(() => TransitTarget.Run(input));

            Assert.True(error is null, $"{Convert.ToHexString(input)}: {error}");
        }
    }
}
