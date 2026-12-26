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

    private static EncryptionContext Record { get; } = EncryptionContext.Create(Guid.NewGuid(), "sample", "1");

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
        var probe = new ProbeProvider(Provider, context);
        await using var services = CreateCore(probe);
        await services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(new byte[1], Record, cancellationToken);
        return probe.Wrapped!;
    }

    /// <summary>
    /// Unwraps a key through the core, for failures only: the envelope is written with another data key, so an accepted wrapped key
    /// ends with <see cref="EnvelopeAuthenticationException"/>.
    /// </summary>
    public async Task UnwrapAsync(byte[] wrapped, WrapContext context, CancellationToken cancellationToken)
    {
        await using var services = CreateCore(new ProbeProvider(Provider, context) { Wrapped = wrapped });
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();
        var envelope = await encryptor.EncryptAsync(new byte[1], Record, cancellationToken);
        using var plaintext = await encryptor.DecryptAsync(envelope, Record, cancellationToken);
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

    private static ServiceProvider CreateCore(IKeyWrappingProvider provider) => new ServiceCollection()
        .AddSingleton(provider)
        .AddKeyshift(static x => x.Policies.Add(CreatePolicy()))
        .BuildServiceProvider();

    /// <summary>Calls the adapter with the context of the test instead of the one chosen by the core.</summary>
    private sealed class ProbeProvider(IKeyWrappingProvider inner, WrapContext context) : IKeyWrappingProvider
    {
        public string ProviderId => inner.ProviderId;

        public ProviderCapabilities Capabilities => inner.Capabilities;

        /// <summary>The wrapped key. When the test sets it, a wrap returns it without calling the adapter.</summary>
        public byte[]? Wrapped { get; set; }

        public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext _, CancellationToken cancellationToken) =>
            Wrapped ??= await inner.WrapAsync(dataKey, context, cancellationToken);

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext _, CancellationToken cancellationToken) =>
            inner.UnwrapAsync(wrappedKey, destination, context, cancellationToken);
    }
}
