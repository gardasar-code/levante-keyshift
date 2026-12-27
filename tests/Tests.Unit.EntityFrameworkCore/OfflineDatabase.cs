using Microsoft.EntityFrameworkCore;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

/// <summary>Context with the model of the PostgreSQL provider. There is no server, so any query would fail.</summary>
internal static class OfflineDatabase
{
    public static TestDbContext Create() =>
        new(new DbContextOptionsBuilder<TestDbContext>().UseNpgsql("Host=127.0.0.1;Port=1").Options);
}
