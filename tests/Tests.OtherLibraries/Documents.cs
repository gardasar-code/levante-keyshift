namespace Levante.Keyshift.Tests.OtherLibraries;

/// <summary>One row of the table. <c>Old</c> holds the columns of the old library.</summary>
internal sealed record Document<TOld>(Guid Id, Guid TenantId, long Revision, TOld Old, byte[]? Envelope);

/// <summary>
/// The table in memory. It follows the conditions of the SQL in docs/operations/from-another-library.md; how PostgreSQL itself
/// behaves with these conditions is checked by PlaintextMigrationTests.
/// </summary>
internal sealed class DocumentStore<TOld>
{
    private readonly Lock _lock = new();
    private readonly SortedDictionary<Guid, Document<TOld>> _rows = [];

    public Document<TOld> Read(Guid id)
    {
        lock (_lock)
        {
            return _rows[id];
        }
    }

    public void Add(Guid id, Guid tenantId, TOld old, byte[]? envelope = null)
    {
        lock (_lock)
        {
            _rows.Add(id, new(id, tenantId, Revision: 1, old, envelope));
        }
    }

    /// <summary>Write of the application version that writes both columns.</summary>
    public void Update(Guid id, TOld old, byte[] envelope)
    {
        lock (_lock)
        {
            _rows[id] = _rows[id] with { Old = old, Envelope = envelope, Revision = _rows[id].Revision + 1 };
        }
    }

    /// <summary>Write of the application version that does not know about the envelope.</summary>
    public void UpdateOld(Guid id, TOld old)
    {
        lock (_lock)
        {
            _rows[id] = _rows[id] with { Old = old };
        }
    }

    /// <summary>Change of a column that has nothing to do with the encrypted value.</summary>
    public void Touch(Guid id)
    {
        lock (_lock)
        {
            _rows[id] = _rows[id] with { Revision = _rows[id].Revision + 1 };
        }
    }

    public Task<List<Document<TOld>>> ReadUnmovedAsync(Guid after, int count, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_lock)
        {
            return Task.FromResult(
                _rows.Values.Where(x => x.Envelope is null && x.Id.CompareTo(after) > 0).Take(count).ToList());
        }
    }

    /// <returns><see langword="false"/> if the record has another revision by now.</returns>
    public Task<bool> TryMoveAsync(Guid id, long revision, byte[] envelope, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        lock (_lock)
        {
            if (_rows[id].Revision != revision)
            {
                return Task.FromResult(false);
            }

            _rows[id] = _rows[id] with { Envelope = envelope, Revision = revision + 1 };
            return Task.FromResult(true);
        }
    }
}
