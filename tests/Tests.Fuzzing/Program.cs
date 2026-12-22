using System.Text.Json;
using Levante.Keyshift.Tests.Fuzzing;
using SharpFuzz;

// Usage: see README.md.
//   <target>                  one input from stdin; under afl-fuzz, a persistent loop
//   <target> --seed <dir>     writes the initial corpus
//   <target> --replay <path>  runs saved inputs and prints the failing ones
if (args.Length is not (1 or 3))
{
    return Usage();
}

ReadOnlySpanAction? target = args[0] switch
{
    "envelope" => EnvelopeTarget.Run,
    "transit" => TransitTarget.Run,
    _ => null,
};
if (target is null)
{
    return Usage();
}

if (args.Length == 1)
{
    Fuzzer.Run(stream =>
    {
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        target(buffer.GetBuffer().AsSpan(0, (int)buffer.Length));
    });
    return 0;
}

return args[1] switch
{
    "--seed" => Seed(args[2]),
    "--replay" => Replay(args[2]),
    _ => Usage(),
};

int Seed(string directory)
{
    Directory.CreateDirectory(directory);
    var seeds = args[0] == "transit" ? TransitTarget.Seeds : ReadVectors();
    for (var index = 0; index < seeds.Count; index++)
    {
        File.WriteAllBytes(Path.Combine(directory, $"seed-{index}"), seeds[index]);
    }

    return 0;
}

int Replay(string path)
{
    var failed = 0;
    string[] files = Directory.Exists(path) ? Directory.GetFiles(path) : [path];
    foreach (var file in files)
    {
        try
        {
            target(File.ReadAllBytes(file));
        }
#pragma warning disable CA1031 // Any exception that leaves the target is a finding.
        catch (Exception exception)
#pragma warning restore CA1031
        {
            failed++;
            Console.WriteLine($"{file}: {exception}");
        }
    }

    Console.WriteLine($"inputs: {files.Length}, failed: {failed}");
    return failed == 0 ? 0 : 1;
}

static List<byte[]> ReadVectors()
{
    var seeds = new List<byte[]>();
    foreach (var file in Directory.GetFiles(Path.Combine(AppContext.BaseDirectory, "vectors"), "*.json"))
    {
        using var document = JsonDocument.Parse(File.ReadAllBytes(file));
        seeds.AddRange(document.RootElement.GetProperty("samples").EnumerateArray()
            .Select(static x => x.GetProperty("envelopeBase64").GetBytesFromBase64()));
    }

    return seeds;
}

static int Usage()
{
    Console.Error.WriteLine("usage: Tests.Fuzzing envelope|transit [--seed <dir> | --replay <file or dir>]");
    return 2;
}
