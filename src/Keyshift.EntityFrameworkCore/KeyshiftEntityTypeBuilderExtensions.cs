using System.Diagnostics.CodeAnalysis;
using System.Linq.Expressions;
using Levante.Keyshift;
using Levante.Keyshift.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;
using Microsoft.EntityFrameworkCore.Metadata;
using Microsoft.EntityFrameworkCore.Metadata.Builders;

namespace Microsoft.EntityFrameworkCore;

/// <summary>Envelope properties in the model.</summary>
[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
public static class KeyshiftEntityTypeBuilderExtensions
{
    /// <summary>
    /// Maps a property that holds an envelope and tells <see cref="IEntityEncryptor"/> which context it is bound to: the purpose,
    /// the tenant property and the primary key.
    /// </summary>
    /// <typeparam name="TEntity">Entity type.</typeparam>
    /// <param name="builder">Entity type. Its primary key must be known already: call <c>HasKey</c> first if you need it.</param>
    /// <param name="envelope">Property with the envelope. Plaintext in it is rejected when it is saved.</param>
    /// <param name="purpose">
    /// Data purpose, it selects the policy. Every envelope property of the model needs its own one. It is a part of the context:
    /// after a change old records cannot be read.
    /// </param>
    /// <param name="tenant">
    /// Property with the tenant. It can no longer be changed in a saved entity and becomes a concurrency token: <c>SaveChanges</c>
    /// updates and deletes a row only if its tenant is the one of the entity. This works only if the tenant and the envelope are in
    /// one table.
    /// </param>
    /// <returns>Builder of the envelope property, for the column name, the maximum length and so on.</returns>
    /// <exception cref="ArgumentException">The purpose is invalid or is already used by another property.</exception>
    /// <exception cref="InvalidOperationException">
    /// The primary key is unknown, composite or not a <see cref="Guid"/>, <see cref="int"/>, <see cref="long"/> or
    /// <see cref="string"/>.
    /// </exception>
    public static PropertyBuilder<byte[]?> HasEnvelope<TEntity>(
        this EntityTypeBuilder<TEntity> builder,
        Expression<Func<TEntity, byte[]?>> envelope,
        string purpose,
        Expression<Func<TEntity, Guid>> tenant)
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(builder);
        ArgumentNullException.ThrowIfNull(envelope);
        ArgumentNullException.ThrowIfNull(tenant);
        if (!EncryptionContext.TryCreate(Guid.AllBitsSet, purpose, "id", out _))
        {
            throw new ArgumentException("LKS5503: purpose must be 1 to 256 bytes of valid UTF-8.", nameof(purpose));
        }

        EnvelopeBinding.GetKey(builder.Metadata);
        var property = builder.Property(envelope);
        if (IsUsed(builder.Metadata.Model, purpose, property.Metadata))
        {
            // Otherwise the envelopes of two columns, or of two tables with equal ids, could be swapped unnoticed.
            throw new ArgumentException("LKS5503: purpose is already used by another envelope property.", nameof(purpose));
        }

        var owner = builder.Property(tenant).Metadata;
        owner.SetAfterSaveBehavior(PropertySaveBehavior.Throw);

        // DbContext.Update leaves the tenant out of the statement without an error. With the tenant in its condition, a detached
        // entity with the id of another tenant cannot overwrite the row of that tenant.
        owner.IsConcurrencyToken = true;
        EnvelopeBinding.Set(property.Metadata, purpose, owner);

        // Lambdas and not a converter class: the generated code of a compiled model works with them under Native AOT as well.
        // Without a comparer EF Core logs a warning for every such property.
        return property.HasConversion(
            static x => EnvelopeColumn.Check(x!), static x => x, new ArrayStructuralComparer<byte>());
    }

    private static bool IsUsed(IMutableModel model, string purpose, IMutableProperty property) => model.GetEntityTypes()
        .SelectMany(static x => x.GetDeclaredProperties())
        .Any(x => x != property && EnvelopeBinding.Find(x)?.Purpose == purpose);
}
