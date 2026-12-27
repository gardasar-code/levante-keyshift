namespace Levante.Keyshift.Tests.OtherLibraries;

/// <summary>The code from docs/operations/from-another-library.md. Only reading of the old record differs between the libraries.</summary>
internal sealed class DocumentMover<TOld>(
    DocumentStore<TOld> store,
    IEnvelopeEncryptor encryptor,
    Func<Document<TOld>, CancellationToken, Task<byte[]>> readOld)
{
    public static EncryptionContext CreateContext(Guid id, Guid tenantId) =>
        EncryptionContext.Create(tenantId, "document.text", id.ToString());

    public async Task<List<Guid>> MoveAsync(int batchSize, int maxSkipped, CancellationToken ct)
    {
        var skipped = new List<Guid>();
        var last = Guid.Empty; // Not used as a record id.
        while (await store.ReadUnmovedAsync(last, batchSize, ct) is { Count: > 0 } batch)
        {
            foreach (var document in batch)
            {
                byte[] text;
                try
                {
                    text = await readOld(document, ct);
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    skipped.Add(document.Id);
                    if (skipped.Count > maxSkipped)
                    {
                        throw new InvalidOperationException("Too many unreadable records: check the old KMS and key storage.", e);
                    }

                    continue;
                }

                var envelope = await encryptor.EncryptAsync(text, CreateContext(document.Id, document.TenantId), ct);

                // If the revision has changed, nothing is written: the application has already saved a newer value.
                await store.TryMoveAsync(document.Id, document.Revision, envelope, ct);
            }

            last = batch[^1].Id;
        }

        return skipped;
    }

    public async Task<bool> IsMatchAsync(Document<TOld> document, CancellationToken ct)
    {
        if (document.Envelope is null)
        {
            return false;
        }

        var old = await readOld(document, ct);
        using var text = await encryptor.DecryptAsync(document.Envelope, CreateContext(document.Id, document.TenantId), ct);
        return text.Span.SequenceEqual(old);
    }
}
