using System.Diagnostics.CodeAnalysis;
using System.Linq.Expressions;
using Microsoft.EntityFrameworkCore;

namespace Levante.Keyshift.EntityFrameworkCore;

/// <summary>
/// Encrypts and decrypts the properties mapped with
/// <see cref="KeyshiftEntityTypeBuilderExtensions.HasEnvelope{TEntity}(Microsoft.EntityFrameworkCore.Metadata.Builders.EntityTypeBuilder{TEntity}, Expression{Func{TEntity, byte[]}}, string, Expression{Func{TEntity, Guid}})"/>.
/// The KMS is called once per 128 entities or 32 MiB of data with the same key. Thread-safe, but a <see cref="DbContext"/> is not.
/// </summary>
/// <remarks>
/// Saving and querying never call the KMS. Both methods refuse to work inside a transaction, because a slow KMS would hold the
/// connection and its locks. A transaction on another connection is not visible to them.
/// </remarks>
[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
public interface IEntityEncryptor
{
    /// <summary>Encrypts the data and puts the envelopes into the entities. Save them with <c>SaveChanges</c> as usual.</summary>
    /// <typeparam name="TEntity">Entity type.</typeparam>
    /// <param name="context">Context with the model. New entities must be added to it, so that their keys are known.</param>
    /// <param name="items">Entities with the data, any number. If an entity is repeated, its last data is used.</param>
    /// <param name="envelope">Property mapped with <c>HasEnvelope</c>.</param>
    /// <param name="tenantId">Tenant from a trusted source. All entities must belong to it.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>Task. If it fails, no entity is changed.</returns>
    /// <exception cref="KeyshiftException">The first error of the core or the KMS.</exception>
    /// <exception cref="InvalidOperationException">
    /// A transaction is open, an entity belongs to another tenant or its key is not known yet. The KMS was not called.
    /// </exception>
    /// <exception cref="ArgumentException">The property is not an envelope, or a tenant or key cannot be a context.</exception>
    Task EncryptAsync<TEntity>(
        DbContext context,
        IReadOnlyList<EntityPlaintext<TEntity>> items,
        Expression<Func<TEntity, byte[]?>> envelope,
        Guid tenantId,
        CancellationToken cancellationToken = default)
        where TEntity : class;

    /// <summary>Decrypts the envelopes of the entities. The entities themselves do not change.</summary>
    /// <typeparam name="TEntity">Entity type.</typeparam>
    /// <param name="context">Context with the model. The entities may be read with or without tracking.</param>
    /// <param name="entities">Entities, any number.</param>
    /// <param name="envelope">Property mapped with <c>HasEnvelope</c>.</param>
    /// <param name="tenantId">Tenant from a trusted source. All entities must belong to it.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>
    /// Data or an error for each entity, in the same order. Must be disposed. After a transient error of a provider the remaining parts of
    /// a long list get the same error without a call.
    /// </returns>
    /// <exception cref="InvalidOperationException">
    /// A transaction is open, an entity belongs to another tenant or has no key. The KMS was not called.
    /// </exception>
    /// <exception cref="ArgumentException">The property is not an envelope, or a tenant or key cannot be a context.</exception>
    Task<DecryptedEntities<TEntity>> DecryptAsync<TEntity>(
        DbContext context,
        IReadOnlyList<TEntity> entities,
        Expression<Func<TEntity, byte[]?>> envelope,
        Guid tenantId,
        CancellationToken cancellationToken = default)
        where TEntity : class;
}
