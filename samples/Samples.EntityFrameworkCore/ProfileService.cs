using System.Text;
using Levante.Keyshift.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace Levante.Keyshift.Samples.EntityFrameworkCore;

/// <summary>Writes and reads whole pages with one KMS call each.</summary>
internal sealed class ProfileService(IDbContextFactory<ProfileContext> database, IEntityEncryptor encryptor)
{
    public async Task AddAsync(Guid tenantId, IReadOnlyList<(string Name, string Email)> people, CancellationToken cancellationToken)
    {
        await using var db = await database.CreateDbContextAsync(cancellationToken);
        var items = people.Select(x => new EntityPlaintext<Profile>(
            new Profile { TenantId = tenantId, Name = x.Name }, Encoding.UTF8.GetBytes(x.Email))).ToList();
        db.AddRange(items.Select(static x => x.Entity));
        await encryptor.EncryptAsync(db, items, static x => x.EmailEnvelope, tenantId, cancellationToken);
        await db.SaveChangesAsync(cancellationToken);
    }

    /// <summary>One page in the order of ids.</summary>
    /// <param name="tenantId">Tenant of the authenticated user, never from the request.</param>
    /// <param name="after">Last id of the previous page.</param>
    /// <param name="count">Page size.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<List<(Guid Id, string Name, string? Email)>> ReadPageAsync(
        Guid tenantId, Guid after, int count, CancellationToken cancellationToken)
    {
        await using var db = await database.CreateDbContextAsync(cancellationToken);
        var page = await db.Profiles.AsNoTracking()
            .Where(x => x.TenantId == tenantId && x.Id > after)
            .OrderBy(static x => x.Id)
            .Take(count)
            .ToListAsync(cancellationToken);
        using var emails = await encryptor.DecryptAsync(db, page, static x => x.EmailEnvelope, tenantId, cancellationToken);

        // Here one unreadable record fails the page. A list on a screen could show the others and mark this one.
        return [.. emails.Select(static x => x.IsSuccess
            ? (x.Entity.Id, x.Entity.Name, x.Plaintext is null ? null : Encoding.UTF8.GetString(x.Plaintext.Span))
            : throw x.Error)];
    }
}
