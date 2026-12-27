using System.Globalization;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;

namespace Levante.Keyshift.EntityFrameworkCore;

/// <summary>What the model says about the context of an envelope property. Kept in annotations, so a compiled model has it too.</summary>
internal readonly record struct EnvelopeBinding(string Purpose, string TenantProperty)
{
    private const string PurposeAnnotation = "Keyshift:Purpose";
    private const string TenantAnnotation = "Keyshift:Tenant";

    public static void Set(IMutableProperty envelope, string purpose, IReadOnlyProperty tenant)
    {
        envelope.SetAnnotation(PurposeAnnotation, purpose);
        envelope.SetAnnotation(TenantAnnotation, tenant.Name);
    }

    public static EnvelopeBinding? Find(IReadOnlyProperty property) =>
        property.FindAnnotation(PurposeAnnotation)?.Value is string purpose
        && property.FindAnnotation(TenantAnnotation)?.Value is string tenant
            ? new EnvelopeBinding(purpose, tenant)
            : null;

    /// <summary>The key can change after <c>HasEnvelope</c>, so the encryptor checks it as well.</summary>
    public static IReadOnlyProperty GetKey(IReadOnlyEntityType entityType) =>
        entityType.FindPrimaryKey()?.Properties is [var key]
        && (key.ClrType == typeof(Guid) || key.ClrType == typeof(int) || key.ClrType == typeof(long) || key.ClrType == typeof(string))
            ? key
            : throw new InvalidOperationException(
                "LKS5502: an entity with an envelope needs a primary key of one property of type Guid, int, long or string. "
                + "Configure the key before HasEnvelope.");

    /// <summary>Creates the context of one entity. Works without the KMS and the database.</summary>
    public EncryptionContext CreateContext(EntityEntry entry, Guid tenantId)
    {
        // The tenant of the row alone proves nothing: a query without a tenant filter would decrypt the data of others.
        if (entry.Property(TenantProperty).CurrentValue is not Guid owner || owner != tenantId)
        {
            throw new InvalidOperationException("LKS5506: the entity belongs to another tenant. Filter the query by the tenant.");
        }

        var key = entry.Property(GetKey(entry.Metadata).Name);
        if (key.IsTemporary || Equals(key.CurrentValue, key.Metadata.Sentinel))
        {
            throw new InvalidOperationException(
                "LKS5505: the primary key of the entity is not known yet. Add the entity to the context first. "
                + "If the database creates the key, save the entity before encrypting.");
        }

        return EncryptionContext.Create(tenantId, Purpose, FormatKey(key.CurrentValue));
    }

    /// <summary>A part of the stored data (ADR-026). It must never change, otherwise old records cannot be read.</summary>
    private static string FormatKey(object? key) => key switch
    {
        Guid x => x.ToString("D"),
        int x => x.ToString(CultureInfo.InvariantCulture),
        long x => x.ToString(CultureInfo.InvariantCulture),
        _ => (string)key!,
    };
}
