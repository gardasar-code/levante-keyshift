using Levante.Keyshift.Samples.CustomAdapter;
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

    /// <summary>
    /// Wraps a data key. Only the core creates data keys, so the wrapped key is caught on its way to the core.
    /// </summary>
    public async Task<byte[]> WrapAsync(WrapContext context, CancellationToken cancellationToken)
    {
        var recorder = new WrapRecorder(Provider, context);
        await using var services = new ServiceCollection()
            .AddSingleton<IKeyWrappingProvider>(recorder)
            .AddKeyshift(static x => x.Policies.Add(CreatePolicy()))
            .BuildServiceProvider();
        await services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(
            new byte[1], EncryptionContext.Create(Guid.NewGuid(), "sample", "1"), cancellationToken);
        return recorder.Wrapped;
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

    /// <summary>Wraps with the context of the test instead of the one chosen by the core, and keeps the result.</summary>
    private sealed class WrapRecorder(IKeyWrappingProvider inner, WrapContext context) : IKeyWrappingProvider
    {
        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => inner.Capabilities;

        public byte[] Wrapped { get; private set; } = [];

        public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext _, CancellationToken cancellationToken) =>
            Wrapped = await inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext _, CancellationToken cancellationToken) =>
            throw new NotSupportedException();
    }
}
