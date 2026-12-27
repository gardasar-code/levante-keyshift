using Levante.Keyshift.Samples.CustomAdapter;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Samples;

/// <summary>Temporary key file with one key, and the adapter from the container, as an application gets it.</summary>
internal sealed class KeyFileStand : IDisposable
{
    public const string ProviderId = "local-file";
    public const string Key = "profile-key";

    /// <summary>The name is in the options, but the file has no such key.</summary>
    public const string AbsentKey = "absent-key";

    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-sample-");
    private readonly ServiceProvider _services;

    public KeyFileStand()
    {
        KeysFile = Path.Combine(_directory.FullName, "keys.txt");
        Rotate();
        _services = new ServiceCollection()
            .AddKeyshiftLocalFileKms(ProviderId, Configure)
            .BuildServiceProvider();
        Provider = _services.GetRequiredService<IKeyWrappingProvider>();
    }

    public string KeysFile { get; }

    public IKeyWrappingProvider Provider { get; }

    public static WrapContext Context { get; } = new(Key, new byte[32]);

    public void Configure(LocalFileKmsOptions options)
    {
        options.KeysFile = KeysFile;
        options.KeyIds.Add(Key);
        options.KeyIds.Add(AbsentKey);
    }

    public void Rotate(string keyId = Key) => LocalKeyFile.AddKeyVersion(KeysFile, keyId);

    /// <summary>Wraps a new data key.</summary>
    public async Task<byte[]> WrapAsync(WrapContext context, CancellationToken cancellationToken)
    {
        using var key = TestSecretKey.Generate();
        return await Provider.WrapAsync(key, context, cancellationToken);
    }

    /// <summary>Unwraps a key and drops it.</summary>
    public async Task UnwrapAsync(byte[] wrapped, WrapContext context, CancellationToken cancellationToken)
    {
        using var key = TestSecretKey.CreateEmpty();
        await Provider.UnwrapAsync(wrapped, key, context, cancellationToken);
    }

    public static PolicyOptions CreatePolicy(string keyId = Key) => new()
    {
        Purpose = "sample",
        Write = new RouteOptions { ProviderId = ProviderId, KeyId = keyId },
    };

    public void Dispose()
    {
        _services.Dispose();
        _directory.Delete(recursive: true);
    }
}
