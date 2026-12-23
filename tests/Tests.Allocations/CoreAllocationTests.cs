using System.Buffers;
using System.Diagnostics;
using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Allocations;

/// <summary>
/// Allocated bytes per operation of the core, 4 KiB of data. Unlike time, they do not depend on the load of the machine.
/// The limits are the exact values for a Release build. If a change needs more memory on purpose, raise the limit with it.
/// </summary>
public sealed class CoreAllocationTests : IDisposable
{
    private const int Size = 4096;

    private static readonly EncryptionContext Context = EncryptionContext.Create(
        Guid.Parse("00112233-4455-6677-8899-aabbccddeeff"), "profile.email", "profile-1");

    private readonly CancellationToken _cancellationToken = TestContext.Current.CancellationToken;
    private readonly byte[] _plaintext = new byte[Size];
    private readonly ServiceProvider _services = CreateServices("kms-a");

    [Fact]
    public void Should_StayWithinLimit_When_Encrypting()
    {
        var encryptor = _services.GetRequiredService<IEnvelopeEncryptor>();

        AssertAllocates(net10: 5160, net11: 5136, () => encryptor.EncryptAsync(_plaintext, Context, _cancellationToken));
    }

    [Fact]
    public void Should_StayWithinLimit_When_EncryptingToWriter()
    {
        var encryptor = _services.GetRequiredService<IEnvelopeEncryptor>();
        var writer = new ArrayBufferWriter<byte>(encryptor.GetMaxEnvelopeSize(Size));

        AssertAllocates(net10: 856, net11: 832, () =>
        {
            writer.ResetWrittenCount();
            return encryptor.EncryptAsync(_plaintext, Context, writer, _cancellationToken);
        });
    }

    [Fact]
    public async Task Should_StayWithinLimit_When_Decrypting()
    {
        var encryptor = _services.GetRequiredService<IEnvelopeEncryptor>();
        var envelope = await encryptor.EncryptAsync(_plaintext, Context, _cancellationToken);

        AssertAllocates(net10: 4880, net11: 4864, () => encryptor.DecryptAsync(envelope, Context, _cancellationToken));
    }

    [Fact]
    public async Task Should_StayWithinLimit_When_Migrating()
    {
        var envelope = await _services.GetRequiredService<IEnvelopeEncryptor>()
            .EncryptAsync(_plaintext, Context, _cancellationToken);
        await using var services = CreateServices("kms-b", _services.GetRequiredService<IKeyWrappingProvider>());
        var migrator = services.GetRequiredService<IEnvelopeMigrator>();

        AssertAllocates(net10: 10040, net11: 10000, () => migrator.MigrateAsync(envelope, Context, _cancellationToken));
    }

    public void Dispose() => _services.Dispose();

    private static ServiceProvider CreateServices(string write, IKeyWrappingProvider? source = null)
    {
        var services = new ServiceCollection().AddSingleton<IKeyWrappingProvider>(new InstantProvider(write));
        if (source is not null)
        {
            services.AddSingleton(source);
        }

        return services
            .AddKeyshift(options =>
            {
                var policy = new PolicyOptions
                {
                    Purpose = Context.Purpose,
                    Write = new RouteOptions { ProviderId = write, KeyId = "key" },
                };
                if (source is not null)
                {
                    policy.Read.Add(new RouteOptions { ProviderId = source.ProviderId, KeyId = "key" });
                }

                options.Policies.Add(policy);
            })
            .BuildServiceProvider();
    }

    private static void AssertAllocates(long net10, long net11, Func<Task> operation)
    {
        var limit = Environment.Version.Major == 10 ? net10 : net11;
        Assert.SkipWhen(
            typeof(IEnvelopeEncryptor).Assembly.GetCustomAttribute<DebuggableAttribute>()?.IsJITOptimizerDisabled is true,
            "The limits are for an optimized build.");

        // AesGcm holds a handle whose size depends on the operating system, so its share is measured and subtracted.
        var actual = Measure(operation) - Measure(EncryptWithoutSdk);

        Assert.True(actual <= limit, $"Allocated {actual} bytes per operation, the limit is {limit}.");
    }

    /// <summary>The minimum of several calls: the first ones also allocate caches of the runtime.</summary>
    private static long Measure(Func<Task> operation)
    {
        var minimum = long.MaxValue;
        for (var i = 0; i < 100; i++)
        {
            var before = GC.GetAllocatedBytesForCurrentThread();
            var task = operation();
            var allocated = GC.GetAllocatedBytesForCurrentThread() - before;

            // The counter belongs to the thread: an operation that continued on another one would be measured only in part.
            Assert.True(task.IsCompletedSuccessfully);
            minimum = Math.Min(minimum, allocated);
        }

        return minimum;
    }

    private static Task EncryptWithoutSdk()
    {
        Span<byte> buffer = stackalloc byte[SecretKey.Size + 12 + 16];
        using var aes = new AesGcm(buffer[..SecretKey.Size], 16);
        aes.Encrypt(buffer.Slice(SecretKey.Size, 12), default, default, buffer[^16..]);
        return Task.CompletedTask;
    }
}
