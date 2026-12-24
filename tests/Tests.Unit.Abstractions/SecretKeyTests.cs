using System.Runtime.CompilerServices;

namespace Levante.Keyshift.Tests.Unit.Abstractions;

public sealed class SecretKeyTests
{
    [Fact]
    public void Should_Expose_Imported_Bytes_When_Length_Is_32()
    {
        byte[] value = [.. Enumerable.Range(0, 32).Select(static x => (byte)x)];
        var copy = new byte[32];
        using var key = SecretKey.CreateEmpty();

        key.Import(value);
        key.Read(copy, static (bytes, target) => bytes.CopyTo(target));

        Assert.True(key.HasValue);
        Assert.Equal(value, copy);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    public void Should_Reject_Import_When_Length_Is_Wrong(int length)
    {
        using var key = SecretKey.CreateEmpty();

        Assert.Throws<ArgumentException>(() => key.Import(new byte[length]));
        Assert.False(key.HasValue);
    }

    [Fact]
    public void Should_Reject_Access_When_Key_Is_Empty_Or_Filled_Twice()
    {
        using var empty = SecretKey.CreateEmpty();
        using var filled = SecretKey.Generate();

        Assert.Throws<InvalidOperationException>(() => empty.Read(0, static (_, _) => { }));
        Assert.Throws<InvalidOperationException>(() => filled.Import(new byte[32]));
    }

    [Fact]
    public void Should_Generate_Different_Keys_When_Called_Twice()
    {
        using var first = SecretKey.Generate();
        using var second = SecretKey.Generate();

        Assert.False(first.DangerousGetBuffer().SequenceEqual(second.DangerousGetBuffer()));
    }

    /// <summary>A position that stays zero in all keys is not random. For a random byte the chance of that is 2^-256.</summary>
    [Fact]
    public void Should_Fill_Every_Byte_When_Key_Is_Generated()
    {
        var seen = new byte[SecretKey.Size];
        for (var i = 0; i < 32; i++)
        {
            using var key = SecretKey.Generate();
            for (var j = 0; j < seen.Length; j++)
            {
                seen[j] |= key.DangerousGetBuffer()[j];
            }
        }

        Assert.DoesNotContain((byte)0, seen);
    }

    /// <summary>The garbage collector must not leave a copy of the key behind. Only a new pinned array is in the oldest generation.</summary>
    [Fact]
    public void Should_Keep_Key_In_Pinned_Memory_When_Created()
    {
        using var key = SecretKey.CreateEmpty();

        Assert.Equal(GC.MaxGeneration, GC.GetGeneration(GetBuffer(key)));

        [UnsafeAccessor(UnsafeAccessorKind.Field, Name = "_buffer")]
        static extern ref byte[] GetBuffer(SecretKey key);
    }

    [Fact]
    [Trait("Acceptance", "T15")]
    public void Should_Zero_Buffer_When_Disposed()
    {
        var key = SecretKey.Generate();
        Assert.True(key.DangerousGetBuffer().ContainsAnyExcept((byte)0));

        key.Dispose();
        key.Dispose();

        Assert.False(key.DangerousGetBuffer().ContainsAnyExcept((byte)0));
        Assert.Throws<ObjectDisposedException>(() => key.Read(0, static (_, _) => { }));
        Assert.Throws<ObjectDisposedException>(() => key.Import(new byte[32]));
    }

    [Fact]
    public async Task Should_Never_Expose_Partially_Cleared_Key_When_Disposed_Concurrently()
    {
        var ct = TestContext.Current.CancellationToken;
        for (var i = 0; i < 200; i++)
        {
            var key = SecretKey.CreateEmpty();
            key.Import([.. Enumerable.Repeat((byte)0xAB, 32)]);
            var reader = Task.Run(
                () =>
                {
                    try
                    {
                        while (true)
                        {
                            key.Read(0, static (bytes, _) => Assert.False(bytes.ContainsAnyExcept((byte)0xAB)));
                        }
                    }
                    catch (ObjectDisposedException)
                    {
                        // Expected termination: the key was disposed between reads.
                    }
                },
                ct);

            await Task.Yield();
            key.Dispose();
            await reader;
        }
    }
}
