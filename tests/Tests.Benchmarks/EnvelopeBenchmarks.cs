using System.Buffers;
using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using BenchmarkDotNet.Attributes;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Benchmarks;

/// <summary>Стоимость самого ядра: KMS в памяти, сети нет. Пропускную способность системы не показывает.</summary>
[MemoryDiagnoser]
[SuppressMessage("Design", "CA1001", Justification = "Поля освобождает GlobalCleanup.")]
public class EnvelopeBenchmarks
{
    private readonly EncryptionContext _context = EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1");
    private readonly ArrayBufferWriter<byte> _writer = new(70_000);
    private readonly byte[] _nonce = new byte[12];
    private readonly byte[] _tag = new byte[16];
    private ServiceProvider _services = null!;
    private IEnvelopeEncryptor _encryptor = null!;
    private AesGcm _aes = null!;
    private byte[] _plaintext = null!;
    private byte[] _ciphertext = null!;
    private byte[] _envelope = null!;

    [Params(256, 4096, 65536)]
    public int Size { get; set; }

    [GlobalSetup]
    public async Task SetupAsync()
    {
        _services = new ServiceCollection()
            .AddSingleton<IKeyWrappingProvider>(new InMemoryKeyWrappingProvider("kms").AddKey("key"))
            .AddKeyshift(static options => options.Policies.Add(new PolicyOptions
            {
                Purpose = "profile.email",
                Write = new RouteOptions { ProviderId = "kms", KeyId = "key" },
            }))
            .BuildServiceProvider();
        _encryptor = _services.GetRequiredService<IEnvelopeEncryptor>();
        _aes = new AesGcm(RandomNumberGenerator.GetBytes(32), 16);
        _plaintext = RandomNumberGenerator.GetBytes(Size);
        _ciphertext = new byte[Size];
        _envelope = await _encryptor.EncryptAsync(_plaintext, _context);
    }

    [GlobalCleanup]
    public void Cleanup()
    {
        _aes.Dispose();
        _services.Dispose();
    }

    [Benchmark(Baseline = true, Description = "AES-256-GCM без SDK")]
    public void RawAes() => _aes.Encrypt(_nonce, _plaintext, _ciphertext, _tag);

    [Benchmark]
    public Task<byte[]> EncryptAsync() => _encryptor.EncryptAsync(_plaintext, _context);

    [Benchmark]
    public async Task<int> EncryptToWriterAsync()
    {
        _writer.ResetWrittenCount();
        return await _encryptor.EncryptAsync(_plaintext, _context, _writer);
    }

    [Benchmark]
    public async Task<int> DecryptAsync()
    {
        using var plaintext = await _encryptor.DecryptAsync(_envelope, _context);
        return plaintext.Span.Length;
    }
}
