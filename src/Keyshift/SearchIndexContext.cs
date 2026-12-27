using System.Diagnostics.CodeAnalysis;

namespace Levante.Keyshift;

/// <summary>
/// Trusted context of a search index. Different tenants and purposes give different indexes of the same value. There is no object
/// identifier here: equal values of different records must match.
/// </summary>
[Experimental(SearchIndexDiagnostics.ExperimentalId)]
public readonly record struct SearchIndexContext
{
    private readonly string? _purpose;
    private readonly string? _indexName;

    private SearchIndexContext(Guid tenantId, string purpose, string indexName)
    {
        TenantId = tenantId;
        _purpose = purpose;
        _indexName = indexName;
    }

    /// <summary>Tenant identifier.</summary>
    public Guid TenantId { get; }

    /// <summary>Purpose of the data. Selects the policy.</summary>
    public string Purpose => _purpose ?? string.Empty;

    /// <summary>Name of the index in the policy. Selects the index key and is not a part of the index itself.</summary>
    public string IndexName => _indexName ?? string.Empty;

    /// <summary>Returns <see langword="false"/> for a default value created bypassing the factory.</summary>
    public bool IsValid => _purpose is not null;

    /// <summary>Creates a context.</summary>
    /// <param name="tenantId">Tenant, not <see cref="Guid.Empty"/>.</param>
    /// <param name="purpose">The same purpose as in <see cref="EncryptionContext"/> of the data.</param>
    /// <param name="indexName">Name from <see cref="SearchIndexOptions.Name"/>.</param>
    /// <exception cref="ArgumentException">An argument fails validation. The message contains no values.</exception>
    public static SearchIndexContext Create(Guid tenantId, string purpose, string indexName)
    {
        // The data context has the same rules for the tenant and the purpose. Its object identifier is not used.
        _ = EncryptionContext.Create(tenantId, purpose, "-");
        return EnvelopeFormat.IsValidId(indexName ?? "")
            ? new SearchIndexContext(tenantId, purpose, indexName!)
            : throw new ArgumentException("LKS5007: index name must match [a-z][a-z0-9-]{0,62}.", nameof(indexName));
    }

    /// <summary>Returns a constant string: context values must not reach logs.</summary>
    public override string ToString() => nameof(SearchIndexContext);
}
