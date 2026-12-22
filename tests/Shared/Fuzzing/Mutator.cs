namespace Levante.Keyshift.Tests.Fuzzing;

/// <summary>
/// Repeatable mutations for the fast tests: they check the fuzzing targets on every platform without AFL. The search
/// for new inputs is done by the fuzzer in Tests.Fuzzing.
/// </summary>
internal static class Mutator
{
    private static readonly byte[] Interesting = [0x00, 0x01, 0x7F, 0x80, 0xFF, (byte)'"', (byte)'\\', (byte)'{', (byte)'}', (byte)'u'];

    public static IEnumerable<byte[]> Mutate(IReadOnlyList<byte[]> seeds, int count, int randomSeed)
    {
#pragma warning disable CA5394 // The sequence must repeat between runs and is unrelated to cryptography.
        var random = new Random(randomSeed);
        for (var index = 0; index < count; index++)
        {
            var data = new List<byte>(seeds[index % seeds.Count]);
            for (var step = random.Next(1, 5); step > 0 && data.Count > 0; step--)
            {
                var position = random.Next(data.Count);
                switch (random.Next(6))
                {
                    case 0:
                        data[position] ^= (byte)(1 << random.Next(8));
                        break;
                    case 1:
                        data[position] = Interesting[random.Next(Interesting.Length)];
                        break;
                    case 2:
                        data.Insert(position, Interesting[random.Next(Interesting.Length)]);
                        break;
                    case 3:
                        data.RemoveAt(position);
                        break;
                    case 4:
                        data.RemoveRange(position, data.Count - position);
                        break;
                    default:
                        var length = random.Next(1, Math.Min(64, data.Count - position) + 1);
                        data.InsertRange(random.Next(data.Count), data.GetRange(position, length));
                        break;
                }
            }

            yield return [.. data];
        }
#pragma warning restore CA5394
    }
}
