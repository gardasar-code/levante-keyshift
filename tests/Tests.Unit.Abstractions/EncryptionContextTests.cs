namespace Levante.Keyshift.Tests.Unit.Abstractions;

public sealed class EncryptionContextTests
{
    private static readonly Guid Tenant = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");

    public static TheoryData<string> InvalidTexts =>
    [
        "",
        new string('a', 257),
        new string('ñ', 129),
        "\uD800",
        "abc\uDC00def",
    ];

    [Fact]
    public void Should_Keep_Values_When_Arguments_Are_Valid()
    {
        var context = EncryptionContext.Create(Tenant, "profile.email", "obj-ñ-42");

        Assert.True(context.IsValid);
        Assert.Equal((Tenant, "profile.email", "obj-ñ-42"), (context.TenantId, context.Purpose, context.ResourceId));
    }

    [Theory]
    [MemberData(nameof(InvalidTexts))]
    public void Should_Reject_Text_When_It_Is_Not_Strict_Utf8_Within_Limits(string text)
    {
        Assert.False(EncryptionContext.TryCreate(Tenant, text, "id", out _));
        Assert.False(EncryptionContext.TryCreate(Tenant, "purpose", text, out _));
        Assert.Throws<ArgumentException>(() => EncryptionContext.Create(Tenant, text, "id"));
        Assert.Throws<ArgumentException>(() => EncryptionContext.Create(Tenant, "purpose", text));
    }

    [Fact]
    public void Should_Accept_Text_When_It_Takes_Exactly_256_Bytes()
    {
        Assert.True(EncryptionContext.TryCreate(Tenant, new string('ñ', 128), new string('a', 256), out _));
    }

    [Fact]
    public void Should_Reject_Context_When_Tenant_Is_Empty()
    {
        Assert.False(EncryptionContext.TryCreate(Guid.Empty, "p", "r", out _));
        Assert.Throws<ArgumentException>(() => EncryptionContext.Create(Guid.Empty, "p", "r"));
    }

    [Fact]
    public void Should_Be_Invalid_When_Created_By_Default()
    {
        Assert.False(default(EncryptionContext).IsValid);
    }

    [Fact]
    public void Should_Not_Normalize_When_Unicode_Forms_Differ()
    {
        var composed = EncryptionContext.Create(Tenant, "p", "\u00E9");
        var decomposed = EncryptionContext.Create(Tenant, "p", "e\u0301");

        Assert.NotEqual(composed, decomposed);
    }

    [Fact]
    [Trait("Acceptance", "T15")]
    public void Should_Hide_Values_When_Converted_To_String()
    {
        var text = $"{EncryptionContext.Create(Tenant, "marker-purpose", "marker-resource")}";
        var error = Assert.Throws<ArgumentException>(
            () => EncryptionContext.Create(Tenant, "marker-purpose", "marker\uD800"));

        Assert.DoesNotContain("marker", text, StringComparison.Ordinal);
        Assert.DoesNotContain("marker", error.Message, StringComparison.Ordinal);
        Assert.StartsWith("LKS5003", error.Message, StringComparison.Ordinal);
    }
}
