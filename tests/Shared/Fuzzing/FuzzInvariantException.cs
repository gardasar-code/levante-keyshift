namespace Levante.Keyshift.Tests.Fuzzing;

/// <summary>The code under test accepted or returned something it must not. The fuzzer reports it as a crash.</summary>
internal sealed class FuzzInvariantException(string message) : Exception(message)
{
    public static void ThrowIf(bool condition, string message)
    {
        if (condition)
        {
            throw new FuzzInvariantException(message);
        }
    }
}
