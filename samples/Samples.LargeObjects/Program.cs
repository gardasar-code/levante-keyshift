using System.Globalization;
using System.Security.Cryptography;
using Levante.Keyshift;
using Levante.Keyshift.Samples.LargeObjects;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

var megabytes = args.Length > 0 ? int.Parse(args[0], CultureInfo.InvariantCulture) : 64;

// An in-memory KMS instead of a real one, for the demo only.
await using var services = new ServiceCollection()
    .AddSingleton<IKeyWrappingProvider>(new InMemoryKeyWrappingProvider("demo").AddKey("document-key"))
    .AddKeyshift(static x =>
    {
        foreach (var purpose in (string[])[LargeObjectStore.ManifestPurpose, LargeObjectStore.PartPurpose])
        {
            x.Policies.Add(new PolicyOptions
            {
                Purpose = purpose,
                Write = new RouteOptions { ProviderId = "demo", KeyId = "document-key" },
            });
        }
    })
    .BuildServiceProvider();

var folder = Directory.CreateTempSubdirectory("keyshift-large-objects-");
try
{
    // Random bytes take the place of a file that a user uploads.
    var sourcePath = Path.Combine(folder.FullName, "source");
    await using (var file = File.Create(sourcePath))
    {
        for (var i = 0; i < megabytes; i++)
        {
            await file.WriteAsync(RandomNumberGenerator.GetBytes(1024 * 1024));
        }
    }

    var storage = new FileStorage(Path.Combine(folder.FullName, "storage"));
    var store = new LargeObjectStore(services.GetRequiredService<IEnvelopeEncryptor>(), storage);
    var (tenant, document) = (Guid.NewGuid(), Guid.NewGuid());

    await using var source = File.OpenRead(sourcePath);
    var manifest = await store.WriteAsync(tenant, document, source, CancellationToken.None);
    Console.WriteLine($"Written: {manifest.Length} bytes in {manifest.PartCount} parts.");

    var copyPath = Path.Combine(folder.FullName, "copy");
    await using (var copy = File.Create(copyPath))
    {
        await store.ReadAsync(tenant, document, copy, offset: 0, count: null, CancellationToken.None);
    }

    if (await GetHashAsync(sourcePath) != await GetHashAsync(copyPath))
    {
        Console.Error.WriteLine("The data is different.");
        return 1;
    }

    Console.WriteLine("Read: the same bytes.");

    using var range = new MemoryStream();
    await store.ReadAsync(tenant, document, range, offset: manifest.Length / 2, count: 100, CancellationToken.None);
    Console.WriteLine($"Read a range: {range.Length} bytes from the middle.");

    File.Delete(storage.GetPartPath(tenant, document, manifest.Version, manifest.PartCount - 1));
    try
    {
        await store.ReadAsync(tenant, document, Stream.Null, offset: 0, count: null, CancellationToken.None);
        Console.Error.WriteLine("The object without its end was accepted.");
        return 1;
    }
    catch (InvalidDataException exception)
    {
        Console.WriteLine($"Refused without the last part: {exception.Message}");
    }

    return 0;
}
finally
{
    folder.Delete(recursive: true);
}

static async Task<string> GetHashAsync(string path)
{
    await using var file = File.OpenRead(path);
    return Convert.ToHexString(await SHA256.HashDataAsync(file));
}
