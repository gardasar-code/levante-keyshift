namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>
/// Business code. Knows neither the algorithm, nor the KMS, nor the key name. The KMS is never called inside a transaction.
/// </summary>
internal sealed class ProfileService(IEnvelopeEncryptor encryptor, ProfileRepository repository)
{
    /// <summary>The same context for writing, reading and migration. It includes the record id, so the application creates the id.</summary>
    public static EncryptionContext CreateContext(Guid tenantId, Guid id) =>
        EncryptionContext.Create(tenantId, "profile.email", id.ToString());

    public async Task<Guid> CreateAsync(Guid tenantId, string email, CancellationToken cancellationToken)
    {
        var id = Guid.CreateVersion7();
        var envelope = await EncryptAsync(tenantId, id, email, cancellationToken);
        await repository.AddAsync(id, tenantId, envelope, cancellationToken);
        return id;
    }

    /// <returns><see langword="null"/> if this tenant has no such profile.</returns>
    public async Task<string?> ReadAsync(Guid tenantId, Guid id, CancellationToken cancellationToken)
    {
        if (await repository.FindEnvelopeAsync(id, tenantId, cancellationToken) is not { } envelope)
        {
            return null;
        }

        return await encryptor.DecryptStringAsync(envelope, CreateContext(tenantId, id), cancellationToken);
    }

    /// <returns><see langword="false"/> if this tenant has no such profile.</returns>
    public async Task<bool> UpdateAsync(Guid tenantId, Guid id, string email, CancellationToken cancellationToken)
    {
        // An unknown id must not cost a KMS call. The update below checks the tenant again.
        if (!await repository.ExistsAsync(id, tenantId, cancellationToken))
        {
            return false;
        }

        var envelope = await EncryptAsync(tenantId, id, email, cancellationToken);
        return await repository.UpdateAsync(id, tenantId, envelope, cancellationToken);
    }

    // The string and the buffers of the request and the response stay in memory until garbage collection.
    private Task<byte[]> EncryptAsync(Guid tenantId, Guid id, string email, CancellationToken cancellationToken) =>
        encryptor.EncryptStringAsync(email, CreateContext(tenantId, id), cancellationToken);
}
