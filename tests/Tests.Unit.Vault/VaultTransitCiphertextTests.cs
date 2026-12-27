using System.Globalization;
using System.Numerics;
using System.Text;
using System.Text.RegularExpressions;
using FsCheck;
using FsCheck.Fluent;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

public sealed partial class VaultTransitCiphertextTests
{
    [Theory]
    [InlineData("vault:v1:AAAA", 1)]
    [InlineData("vault:v12:AAAA", 12)]
    [InlineData("vault:v2147483647:AAAA", int.MaxValue)]
    [InlineData("vault:v3:AA:AA", 3)]
    public void Should_Return_Version_When_Key_Is_Wrapped_By_Transit(string wrappedKey, int expected)
    {
        Assert.True(VaultTransitCiphertext.TryReadUnverifiedKeyVersion(Encoding.ASCII.GetBytes(wrappedKey), out var version));

        Assert.Equal(expected, version);
    }

    [Theory]
    [InlineData("")]
    [InlineData("vault")]
    [InlineData("vault:v")]
    [InlineData("vault:v1")]
    [InlineData("vault:v1:")]
    [InlineData("vault:v:AAAA")]
    [InlineData("vault:1:AAAA")]
    [InlineData("VAULT:v1:AAAA")]
    [InlineData(" vault:v1:AAAA")]
    [InlineData("vault:v1:AA AA")]
    [InlineData("vault:v-1:AAAA")]
    [InlineData("vault:v+1:AAAA")]
    [InlineData("vault:v1.0:AAAA")]
    [InlineData("vault:v0:AAAA")]
    [InlineData("vault:v01:AAAA")]
    [InlineData("vault:v2147483648:AAAA")]
    [InlineData("vault:v18446744073709551617:AAAA")]
    [InlineData("arn:aws:kms:AAAA")]
    public void Should_Not_Return_Version_When_Value_Is_Not_Recognized(string wrappedKey)
    {
        Assert.False(VaultTransitCiphertext.TryReadUnverifiedKeyVersion(Encoding.ASCII.GetBytes(wrappedKey), out var version));

        Assert.Equal(0, version);
    }

    [Fact]
    public void Should_Agree_With_Pattern_When_Bytes_Are_Arbitrary() =>
        Prop.ForAll(Values().ToArbitrary(), static value =>
        {
            // Latin-1 keeps every byte as one character.
            var match = Pattern().Match(Encoding.Latin1.GetString(value));
            var expected = match.Success ? BigInteger.Parse(match.Groups[1].Value, CultureInfo.InvariantCulture) : 0;
            var isExpected = expected > 0 && expected <= int.MaxValue;

            var isRead = VaultTransitCiphertext.TryReadUnverifiedKeyVersion(value, out var version);

            Assert.Equal((isExpected, isExpected ? expected : 0), (isRead, version));
        }).QuickCheckThrowOnFailure();

    [GeneratedRegex(@"\Avault:v([1-9][0-9]*):[!-~]+\z", RegexOptions.CultureInvariant)]
    private static partial Regex Pattern();

    /// <summary>Arbitrary bytes, and values that are close to a real one: most of the arbitrary ones stop at the first byte.</summary>
    private static Gen<byte[]> Values() => Gen.OneOf(
        Bytes(),
        from version in Gen.Elements("", "0", "1", "07", "42", "2147483647", "2147483648", "99999999999999999999", "x")
        from tail in Bytes()
        select (byte[])[.. "vault:v"u8, .. Encoding.ASCII.GetBytes(version), (byte)':', .. tail],
        from version in Gen.Choose(1, int.MaxValue)
        from tail in Gen.Choose('!', '~').Select(static x => (byte)x).ArrayOf(20)
        from position in Gen.Choose(0, 19)
        from replacement in Gen.Choose(0, 255)
        select Replace(
            [.. Encoding.ASCII.GetBytes(string.Create(CultureInfo.InvariantCulture, $"vault:v{version}:")), .. tail],
            position,
            (byte)replacement));

    private static Gen<byte[]> Bytes() =>
        from length in Gen.Choose(0, 40)
        from data in Gen.Choose(0, 255).Select(static x => (byte)x).ArrayOf(length)
        select data;

    private static byte[] Replace(byte[] value, int position, byte replacement)
    {
        value[position] = replacement;
        return value;
    }
}
