using Microsoft.EntityFrameworkCore.Design;
using Microsoft.EntityFrameworkCore.Migrations.Design;
using Microsoft.Extensions.DependencyInjection;
using Npgsql.EntityFrameworkCore.PostgreSQL.Design.Internal;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

public sealed class MigrationFileTests
{
    /// <summary>
    /// The settings that differ from the defaults must get into a migration. This is the generator of <c>dotnet ef migrations add</c>:
    /// the command itself would write the snapshot into the sources of this project.
    /// </summary>
    [Fact]
    public void Should_Write_Column_And_Constraint_When_Migration_Is_Added()
    {
        using var db = new DesignTimeFactory().CreateDbContext([]);
        var services = new ServiceCollection().AddEntityFrameworkDesignTimeServices().AddDbContextDesignTimeServices(db);
#pragma warning disable EF1001 // The tool finds this class by the attribute of the provider.
        new NpgsqlDesignTimeServices().ConfigureDesignTimeServices(services);
#pragma warning restore EF1001
        using var provider = services.BuildServiceProvider();

        var files = provider.GetRequiredService<IMigrationsScaffolder>().ScaffoldMigration("Initial", DotnetEf.Namespace);

        Assert.Contains(
            "email_envelope = table.Column<byte[]>(type: \"bytea\", maxLength: 4096, nullable: true)",
            files.MigrationCode,
            StringComparison.Ordinal);
        Assert.Contains("ck_email_envelope", files.MigrationCode, StringComparison.Ordinal);
        Assert.Contains("\"Keyshift:Purpose\", \"profile.email\"", files.SnapshotCode, StringComparison.Ordinal);
    }
}
