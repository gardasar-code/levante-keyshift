using Levante.Keyshift.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Conventions;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

public sealed class ModelTests
{
    [Fact]
    public void Should_Map_Envelope_When_Key_Is_Supported()
    {
        using var db = OfflineDatabase.Create();

        var property = db.Model.FindEntityType(typeof(Profile))!.FindProperty(nameof(Profile.EmailEnvelope))!;

        Assert.Equal((4096, "email_envelope"), (property.GetMaxLength(), property.GetColumnName()));
        Assert.True(property.IsNullable);
    }

    [Theory]
    [InlineData("")]
    [InlineData(null)]
    public void Should_Reject_Model_When_Purpose_Is_Invalid(string? purpose)
    {
        var error = Assert.Throws<ArgumentException>(() => Build(x => x.Entity<Profile>()
            .HasEnvelope(static y => y.EmailEnvelope, purpose!, static y => y.TenantId)));

        Assert.StartsWith("LKS5503", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Reject_Model_When_Purpose_Is_Used_By_Another_Property()
    {
        var error = Assert.Throws<ArgumentException>(() => Build(static x =>
        {
            x.Entity<Profile>().HasEnvelope(static y => y.EmailEnvelope, "secret", static y => y.TenantId);
            x.Entity<HiLoRecord>().HasEnvelope(static y => y.Secret, "secret", static y => y.TenantId);
        }));

        Assert.StartsWith("LKS5503", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Accept_Model_When_Same_Property_Is_Mapped_Again() => Build(static x =>
    {
        x.Entity<Profile>().HasEnvelope(static y => y.EmailEnvelope, "secret", static y => y.TenantId);
        x.Entity<Profile>().HasEnvelope(static y => y.EmailEnvelope, "secret", static y => y.TenantId);
    });

    [Fact]
    public void Should_Reject_Model_When_Key_Is_Composite() => AssertKeyRejected(static x =>
    {
        x.Entity<Profile>().HasKey(static y => new { y.TenantId, y.Id });
        x.Entity<Profile>().HasEnvelope(static y => y.EmailEnvelope, "secret", static y => y.TenantId);
    });

    [Fact]
    public void Should_Reject_Model_When_Key_Has_Unsupported_Type() => AssertKeyRejected(static x =>
    {
        x.Entity<Profile>().HasKey(static y => y.Version);
        x.Entity<Profile>().HasEnvelope(static y => y.EmailEnvelope, "secret", static y => y.TenantId);
    });

    [Fact]
    public void Should_Reject_Model_When_Key_Is_Not_Configured_Yet() => AssertKeyRejected(
        static x => x.Entity<NamedRecord>().HasEnvelope(static y => y.Secret, "secret", static y => y.TenantId));

    [Fact]
    public void Should_Reject_Model_When_Entity_Has_No_Key() => AssertKeyRejected(static x =>
        x.Entity<Profile>().HasNoKey().HasEnvelope(static y => y.EmailEnvelope, "secret", static y => y.TenantId));

    private static void AssertKeyRejected(Action<ModelBuilder> configure)
    {
        var error = Assert.Throws<InvalidOperationException>(() => Build(configure));

        Assert.StartsWith("LKS5502", error.Message, StringComparison.Ordinal);
    }

    private static void Build(Action<ModelBuilder> configure)
    {
        using var db = OfflineDatabase.Create();
        var builder = new ModelBuilder(ConventionSet.CreateConventionSet(db));
        configure(builder);
        builder.FinalizeModel();
    }
}
