namespace Levante.Keyshift.Samples.PartnerExport;

/// <summary><c>age</c> is missing, is not the pinned one or did not encrypt the export.</summary>
internal sealed class AgeException(string message, Exception? innerException = null) : Exception(message, innerException);
