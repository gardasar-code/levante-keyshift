using System.Globalization;
using System.Runtime.CompilerServices;
using System.Security.Cryptography;
using Levante.Keyshift;
using Levante.Keyshift.Samples.PartnerExport;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

if (args.Length is < 5 or > 7)
{
    Console.Error.WriteLine("Arguments: <age> <SHA-256 of age> <file with the key> <SHA-256 of the key> <export file> [records] [bytes]");
    return 2;
}

var count = args.Length > 5 ? int.Parse(args[5], CultureInfo.InvariantCulture) : 3;
var size = args.Length > 6 ? int.Parse(args[6], CultureInfo.InvariantCulture) : 100;

// An in-memory KMS instead of a real one, for the demo only.
await using var services = new ServiceCollection()
    .AddSingleton<IKeyWrappingProvider>(new InMemoryKeyWrappingProvider("demo").AddKey("profile-key"))
    .AddKeyshift(static x => x.Policies.Add(new PolicyOptions
    {
        Purpose = "profile.document",
        Write = new RouteOptions { ProviderId = "demo", KeyId = "profile-key" },
    }))
    .BuildServiceProvider();
var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();

using var cancellation = new CancellationTokenSource();
Console.CancelKeyPress += (_, e) =>
{
    e.Cancel = true;
    cancellation.Cancel();
};

var exporter = new PartnerExporter(encryptor, AgeProgram.Open(args[0], args[1]));
var recipient = PartnerRecipient.Create(await File.ReadAllTextAsync(args[2]), args[3]);
var exportId = Guid.NewGuid();
var written = await exporter.ExportAsync(ReadRecordsAsync(cancellation.Token), recipient, exportId, args[4], cancellation.Token);
Console.WriteLine($"Export {exportId}: {written} records.");
return 0;

// Takes the place of a query that reads the storage row by row.
async IAsyncEnumerable<ExportRecord> ReadRecordsAsync([EnumeratorCancellation] CancellationToken cancellationToken)
{
    var tenant = Guid.NewGuid();
    for (var i = 1; i <= count; i++)
    {
        var context = EncryptionContext.Create(tenant, "profile.document", $"profile-{i}");
        var envelope = await encryptor.EncryptAsync(RandomNumberGenerator.GetBytes(size), context, cancellationToken);
        yield return new ExportRecord($"profile-{i}", envelope, context);
    }
}
