namespace Levante.Keyshift.Samples.PartnerExport;

/// <summary>Last file of the archive. If it is missing, the export is not complete.</summary>
/// <param name="ExportId">Identifier of the export, the same as in the letter to the partner.</param>
/// <param name="Records">Number of records.</param>
internal sealed record ExportManifest(Guid ExportId, long Records)
{
    public const string FileName = "manifest.json";
}
