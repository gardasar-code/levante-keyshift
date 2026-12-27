using System.Collections;
using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift.EntityFrameworkCore;

/// <summary>Entity with the data to encrypt for it.</summary>
/// <typeparam name="TEntity">Entity type.</typeparam>
/// <param name="Entity">Entity.</param>
/// <param name="Plaintext">Data.</param>
[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
public readonly record struct EntityPlaintext<TEntity>(TEntity Entity, ReadOnlyMemory<byte> Plaintext)
    where TEntity : class;

/// <summary>Decrypted entities in the order of the request. Dispose zeroes the data of all of them.</summary>
/// <typeparam name="TEntity">Entity type.</typeparam>
[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
public sealed class DecryptedEntities<TEntity> : IReadOnlyList<DecryptedEntity<TEntity>>, IDisposable
    where TEntity : class
{
    private readonly DecryptedEntity<TEntity>[] _items;

    /// <summary>Creates a result. The package returns ready results, so this is needed only for a test double.</summary>
    /// <param name="items">Results in the order of the request. The list is copied, the data now belongs to this object.</param>
    public DecryptedEntities(IReadOnlyList<DecryptedEntity<TEntity>> items)
    {
        ArgumentNullException.ThrowIfNull(items);
        _items = [.. items];
        if (_items.Contains(null))
        {
            throw new ArgumentException("A result of an entity must not be null.", nameof(items));
        }
    }

    /// <inheritdoc/>
    public int Count => _items.Length;

    /// <inheritdoc/>
    public DecryptedEntity<TEntity> this[int index] => _items[index];

    /// <inheritdoc/>
    public IEnumerator<DecryptedEntity<TEntity>> GetEnumerator() => _items.AsEnumerable().GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();

    /// <summary>Zeroes the data of all entities.</summary>
    public void Dispose()
    {
        foreach (var item in _items)
        {
            item.Plaintext?.Dispose();
        }
    }
}

/// <summary>Result of decrypting one entity: the data, an error, or neither if the property is <see langword="null"/>.</summary>
/// <typeparam name="TEntity">Entity type.</typeparam>
[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
public sealed class DecryptedEntity<TEntity>
    where TEntity : class
{
    /// <summary>Creates the result of a decrypted entity.</summary>
    /// <param name="entity">Entity.</param>
    /// <param name="plaintext">Decrypted data, or <see langword="null"/> if the entity has no envelope.</param>
    public DecryptedEntity(TEntity entity, SensitiveBuffer? plaintext)
    {
        ArgumentNullException.ThrowIfNull(entity);
        Entity = entity;
        Plaintext = plaintext;
    }

    /// <summary>Creates the result of a failed entity.</summary>
    /// <param name="entity">Entity.</param>
    /// <param name="error">Why it was not decrypted.</param>
    public DecryptedEntity(TEntity entity, KeyshiftException error)
    {
        ArgumentNullException.ThrowIfNull(entity);
        ArgumentNullException.ThrowIfNull(error);
        Entity = entity;
        Error = error;
    }

    /// <summary>Entity from the request.</summary>
    public TEntity Entity { get; }

    /// <summary>Whether there was no error. <see cref="Plaintext"/> can still be <see langword="null"/>: the entity has no envelope.</summary>
    [MemberNotNullWhen(false, nameof(Error))]
    public bool IsSuccess => Error is null;

    /// <summary>Decrypted data, or <see langword="null"/> on an error and if the entity has no envelope. Disposed together with the list.</summary>
    public SensitiveBuffer? Plaintext { get; }

    /// <summary>The same error that <see cref="IEnvelopeEncryptor.DecryptAsync"/> would throw. Do not take it for an empty value.</summary>
    public KeyshiftException? Error { get; }
}
