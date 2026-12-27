using System.Diagnostics.CodeAnalysis;
using System.Linq.Expressions;
using System.Transactions;
using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.ChangeTracking;

namespace Levante.Keyshift.EntityFrameworkCore;

[Experimental(EntityFrameworkCoreDiagnostics.ExperimentalId)]
internal sealed class EntityEncryptor(IEnvelopeEncryptor encryptor) : IEntityEncryptor
{
    public async Task EncryptAsync<TEntity>(
        DbContext context,
        IReadOnlyList<EntityPlaintext<TEntity>> items,
        Expression<Func<TEntity, byte[]?>> envelope,
        Guid tenantId,
        CancellationToken cancellationToken = default)
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(items);
        ThrowIfInvalid(context, envelope);
        var properties = new PropertyEntry<TEntity, byte[]?>[items.Count];
        var requests = new EncryptBatchItem[items.Count];
        for (var i = 0; i < requests.Length; i++)
        {
            (properties[i], var binding) = GetProperty(context, items[i].Entity, envelope, tenantId);
            requests[i] = new EncryptBatchItem(items[i].Plaintext, binding);
        }

        var envelopes = new List<byte[]>(requests.Length);
        foreach (var chunk in Split(requests, static x => x.Plaintext.Length))
        {
            foreach (var result in await encryptor.EncryptBatchAsync(chunk, cancellationToken).ConfigureAwait(false))
            {
                envelopes.Add(result.IsSuccess ? result.Envelope.Value.ToArray() : throw result.Error);
            }
        }

        for (var i = 0; i < properties.Length; i++)
        {
            properties[i].CurrentValue = envelopes[i];
        }
    }

    public async Task<DecryptedEntities<TEntity>> DecryptAsync<TEntity>(
        DbContext context,
        IReadOnlyList<TEntity> entities,
        Expression<Func<TEntity, byte[]?>> envelope,
        Guid tenantId,
        CancellationToken cancellationToken = default)
        where TEntity : class
    {
        ArgumentNullException.ThrowIfNull(entities);
        ThrowIfInvalid(context, envelope);
        var results = new DecryptedEntity<TEntity>[entities.Count];
        var requests = new List<EnvelopeBatchItem>(results.Length);
        var positions = new List<int>(results.Length);
        for (var i = 0; i < results.Length; i++)
        {
            var (property, binding) = GetProperty(context, entities[i], envelope, tenantId);
            results[i] = new DecryptedEntity<TEntity>(entities[i], plaintext: null);
            if (property.CurrentValue is { } value)
            {
                // A value over the limit of an envelope is an error of its row. Uncut, it could exceed the limit of the whole batch.
                requests.Add(new EnvelopeBatchItem(
                    value.AsMemory(0, Math.Min(value.Length, EnvelopeFormat.MaxEnvelopeSize + 1)), binding));
                positions.Add(i);
            }
        }

        try
        {
            var done = 0;
            foreach (var chunk in Split([.. requests], static x => x.Envelope.Length))
            {
                // Not disposed here: its buffers now belong to the results.
                foreach (var item in await encryptor.DecryptBatchAsync(chunk, cancellationToken).ConfigureAwait(false))
                {
                    var position = positions[done++];
                    results[position] = item.IsSuccess
                        ? new DecryptedEntity<TEntity>(results[position].Entity, item.Plaintext)
                        : new DecryptedEntity<TEntity>(results[position].Entity, item.Error);
                }
            }

            return new DecryptedEntities<TEntity>(results);
        }
        catch
        {
            foreach (var result in results)
            {
                result.Plaintext?.Dispose();
            }

            throw;
        }
    }

    private static void ThrowIfInvalid(DbContext context, LambdaExpression envelope)
    {
        ArgumentNullException.ThrowIfNull(context);
        ArgumentNullException.ThrowIfNull(envelope);
        if (context.Database.CurrentTransaction is not null
            || context.Database.GetEnlistedTransaction() is not null
            || Transaction.Current is not null)
        {
            throw new InvalidOperationException(
                "LKS5504: the KMS must not be called inside a transaction. Encrypt or decrypt before it starts or after it ends.");
        }
    }

    private static (PropertyEntry<TEntity, byte[]?> Property, EncryptionContext Context) GetProperty<TEntity>(
        DbContext context, TEntity entity, Expression<Func<TEntity, byte[]?>> envelope, Guid tenantId)
        where TEntity : class
    {
        var entry = context.Entry(entity);
        var property = entry.Property(envelope);
        return EnvelopeBinding.Find(property.Metadata) is { } binding
            ? (property, binding.CreateContext(entry, tenantId))
            : throw new ArgumentException("LKS5501: the property is not mapped with HasEnvelope.", nameof(envelope));
    }

    /// <summary>Parts of the list within the limits of <see cref="EnvelopeBatch"/>. An item over the limit gets a part of its own.</summary>
    private static IEnumerable<ArraySegment<T>> Split<T>(T[] items, Func<T, int> getSize)
    {
        var start = 0;
        long total = 0;
        for (var i = 0; i < items.Length; i++)
        {
            var size = getSize(items[i]);
            if (i > start && (i - start == EnvelopeBatch.MaxCount || total + size > EnvelopeBatch.MaxTotalSize))
            {
                yield return new ArraySegment<T>(items, start, i - start);
                (start, total) = (i, 0);
            }

            total += size;
        }

        if (start < items.Length)
        {
            yield return new ArraySegment<T>(items, start, items.Length - start);
        }
    }
}
