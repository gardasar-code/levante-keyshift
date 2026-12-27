using Microsoft.EntityFrameworkCore;

namespace Levante.Keyshift.Samples.EntityFrameworkCore;

internal sealed class ProfileContext(DbContextOptions<ProfileContext> options) : DbContext(options)
{
    /// <summary>A part of every record. Never change it.</summary>
    public const string EmailPurpose = "profile.email";

    public DbSet<Profile> Profiles => Set<Profile>();

    protected override void OnModelCreating(ModelBuilder modelBuilder) => modelBuilder.Entity<Profile>(static entity =>
    {
        // The model stops plaintext in SaveChanges and in query parameters. The constraint stops it in raw SQL as well.
        entity.ToTable("profiles", static x => x.HasCheckConstraint(
            "ck_profiles_email_envelope", "substring(email_envelope from 1 for 4) = '\\x4B530100'::bytea"));
        entity.HasEnvelope(static x => x.EmailEnvelope, EmailPurpose, static x => x.TenantId)
            .HasColumnName("email_envelope").IsRequired();
        entity.Property(static x => x.Version).IsRowVersion();
    });
}

internal sealed class Profile
{
    /// <summary>EF Core creates it when the entity is added, so it is known before encryption.</summary>
    public Guid Id { get; set; }

    public Guid TenantId { get; set; }

    public required string Name { get; set; }

    /// <summary>Only <c>IEntityEncryptor</c> writes and reads it.</summary>
    public byte[]? EmailEnvelope { get; set; }

    /// <summary><c>xmin</c> of PostgreSQL. The migration job must not overwrite a newer value.</summary>
    public uint Version { get; set; }
}
