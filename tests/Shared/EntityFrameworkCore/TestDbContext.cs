using Microsoft.EntityFrameworkCore;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

public sealed class TestDbContext(DbContextOptions<TestDbContext> options) : DbContext(options)
{
    public static readonly string[] Purposes = ["profile.email", "profile.phone", "identity.secret", "hilo.secret", "named.secret"];

    public DbSet<Profile> Profiles => Set<Profile>();

    public DbSet<IdentityRecord> IdentityRecords => Set<IdentityRecord>();

    public DbSet<HiLoRecord> HiLoRecords => Set<HiLoRecord>();

    public DbSet<NamedRecord> NamedRecords => Set<NamedRecord>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        modelBuilder.Entity<Profile>(static entity =>
        {
            entity.ToTable("profiles", static x => x.HasCheckConstraint(
                "ck_email_envelope", "substring(email_envelope from 1 for 4) = '\\x4B530100'::bytea"));
            entity.HasEnvelope(static x => x.EmailEnvelope, Purposes[0], static x => x.TenantId)
                .HasColumnName("email_envelope").HasMaxLength(4096);
            entity.HasEnvelope(static x => x.PhoneEnvelope, Purposes[1], static x => x.TenantId);
            entity.Property(static x => x.Version).IsRowVersion();
        });
        modelBuilder.Entity<IdentityRecord>().HasEnvelope(static x => x.Secret, Purposes[2], static x => x.TenantId);
        modelBuilder.Entity<HiLoRecord>(static entity =>
        {
            entity.Property(static x => x.Id).UseHiLo("hilo_records_ids");
            entity.HasEnvelope(static x => x.Secret, Purposes[3], static x => x.TenantId);
        });
        modelBuilder.Entity<NamedRecord>(static entity =>
        {
            entity.HasKey(static x => x.Code);
            entity.HasEnvelope(static x => x.Secret, Purposes[4], static x => x.TenantId);
        });
    }
}

public sealed class Profile
{
    public Guid Id { get; set; }

    public Guid TenantId { get; set; }

    public string Name { get; set; } = "";

    public byte[]? EmailEnvelope { get; set; }

    public byte[]? PhoneEnvelope { get; set; }

    public uint Version { get; set; }
}

/// <summary>The database creates the id.</summary>
public sealed class IdentityRecord
{
    public int Id { get; set; }

    public Guid TenantId { get; set; }

    public byte[]? Secret { get; set; }

    public byte[]? Plain { get; set; }
}

/// <summary>EF Core takes the id from a sequence before the save.</summary>
public sealed class HiLoRecord
{
    public long Id { get; set; }

    public Guid TenantId { get; set; }

    public byte[]? Secret { get; set; }
}

public sealed class NamedRecord
{
    public string Code { get; set; } = "";

    public Guid TenantId { get; set; }

    public byte[]? Secret { get; set; }
}
