namespace Levante.Keyshift.Samples.PartnerExport;

/// <summary>One record of the export.</summary>
/// <param name="Name">
/// Name of the file in the archive: Latin letters, digits, <c>-</c> and <c>_</c>. The partner sees it. Names must differ, also when
/// the case of letters is ignored.
/// </param>
/// <param name="Envelope">The envelope from the storage.</param>
/// <param name="Context">The context the record was written with.</param>
internal sealed record ExportRecord(string Name, ReadOnlyMemory<byte> Envelope, EncryptionContext Context);
