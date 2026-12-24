using System.Globalization;
using System.Text;
using System.Text.Json;
using FsCheck;
using FsCheck.Fluent;
using Levante.Keyshift.Tests.Fuzzing;
using Levante.Keyshift.Vault;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>
/// Properties of Transit requests and responses. The inputs differ in each run; a failure prints the input and the seed
/// that repeats it.
/// </summary>
public sealed class TransitJsonPropertyTests
{
    [Fact]
    public void Should_Read_Same_Wrapped_Key_When_Response_Is_Escaped() =>
        Prop.ForAll(WrappedKeys().ToArbitrary(), Escapes(), static (key, escapes) =>
        {
            var body = CreateResponse("ciphertext", key, escapes);

            Assert.Equal(key, Encoding.ASCII.GetString(TransitJson.ReadCiphertext(body)));
            TransitTarget.Run(body);
        }).QuickCheckThrowOnFailure();

    [Fact]
    public void Should_Read_Same_Data_Key_When_Response_Is_Escaped() =>
        Prop.ForAll(Bytes(TransitJson.DataKeySize, TransitJson.DataKeySize).ToArbitrary(), Escapes(), static (key, escapes) =>
        {
            var body = CreateResponse("plaintext", Convert.ToBase64String(key), escapes);
            var actual = new byte[TransitJson.DataKeySize];

            TransitJson.ReadPlaintext(body, actual);

            Assert.Equal(key, actual);
            TransitTarget.Run(body);
        }).QuickCheckThrowOnFailure();

    [Fact]
    public void Should_Reject_Data_Key_When_Its_Length_Differs() =>
        Prop.ForAll(
            Bytes(0, 80).Where(static x => x.Length != TransitJson.DataKeySize).ToArbitrary(), Escapes(), static (key, escapes) =>
        {
            var body = CreateResponse("plaintext", Convert.ToBase64String(key), escapes);
            var actual = new byte[TransitJson.DataKeySize];

            Assert.Throws<KeyProviderException>(() => TransitJson.ReadPlaintext(body, actual));

            Assert.All(actual, static x => Assert.Equal(0, x));
        }).QuickCheckThrowOnFailure();

    [Fact]
    public void Should_Send_Same_Values_When_Request_Is_Written() =>
        Prop.ForAll(WrappedKeys().ToArbitrary(), Bytes(0, 32).ToArbitrary(), static (key, binding) =>
        {
            using var body = TransitJson.CreateCiphertextRequest(Encoding.ASCII.GetBytes(key), binding);

            using var document = JsonDocument.Parse(body.Buffer.AsMemory(0, body.Length));
            Assert.Equal(key, document.RootElement.GetProperty("ciphertext").GetString());
            Assert.Equal(binding.Length > 0, document.RootElement.TryGetProperty("associated_data", out var data));
            Assert.True(binding.Length == 0 || data.GetBytesFromBase64().AsSpan().SequenceEqual(binding));
        }).QuickCheckThrowOnFailure();

    private static Gen<string> WrappedKeys() =>
        from version in Gen.Choose(1, int.MaxValue)
        from length in Gen.Choose(1, 200)
        from text in Gen.Choose('!', '~').Select(static x => (char)x).ArrayOf(length)
        select string.Create(CultureInfo.InvariantCulture, $"vault:v{version}:{new string(text)}");

    private static Gen<byte[]> Bytes(int minimum, int maximum) =>
        from length in Gen.Choose(minimum, maximum)
        from data in Gen.Choose(0, 255).Select(static x => (byte)x).ArrayOf(length)
        select data;

    /// <summary>Which characters are escaped: the pattern repeats along the text.</summary>
    private static Arbitrary<bool[]> Escapes() =>
        (from length in Gen.Choose(1, 8)
         from pattern in Gen.Elements(true, false).ArrayOf(length)
         select pattern).ToArbitrary();

    private static byte[] CreateResponse(string name, string value, bool[] escapes)
    {
        var text = new StringBuilder();
        for (var index = 0; index < value.Length; index++)
        {
            if (escapes[index % escapes.Length] || value[index] is '"' or '\\')
            {
                text.Append(CultureInfo.InvariantCulture, $"\\u{(int)value[index]:x4}");
            }
            else
            {
                text.Append(value[index]);
            }
        }

        return Encoding.ASCII.GetBytes($$$"""{"lease_id":"","data":{"key_version":1,"{{{name}}}":"{{{text}}}"},"warnings":null}""");
    }
}
