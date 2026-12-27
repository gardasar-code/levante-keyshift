using System.Text;
using Levante.Keyshift.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

/// <summary>The SDK with an in-memory KMS and one policy for each purpose of the test model.</summary>
internal sealed class TestEncryption : IDisposable
{
    public static readonly Guid Tenant = Guid.Parse("00112233-4455-6677-8899-aabbccddeeff");
    public static readonly Guid OtherTenant = Guid.Parse("ffeeddcc-bbaa-9988-7766-554433221100");

    private readonly ServiceProvider _services;

    public TestEncryption()
    {
        var services = new ServiceCollection().AddSingleton<IKeyWrappingProvider>(Kms).AddKeyshiftEntityFrameworkCore();
        services.AddKeyshift(static options =>
        {
            foreach (var purpose in TestDbContext.Purposes)
            {
                options.Policies.Add(new PolicyOptions
                {
                    Purpose = purpose,
                    Write = new RouteOptions { ProviderId = "kms", KeyId = "key" },
                });
            }
        });
        _services = services.BuildServiceProvider();
    }

    public CountingKms Kms { get; } = new();

    public IEntityEncryptor Entities => _services.GetRequiredService<IEntityEncryptor>();

    public IEnvelopeEncryptor Encryptor => _services.GetRequiredService<IEnvelopeEncryptor>();

    public static string? GetText(SensitiveBuffer? plaintext) => plaintext is null ? null : Encoding.UTF8.GetString(plaintext.Span);

    public Task EncryptEmailsAsync(TestDbContext db, IReadOnlyList<Profile> profiles, Guid tenant, CancellationToken ct) =>
        Entities.EncryptAsync(db, [.. profiles.Select(static x => new EntityPlaintext<Profile>(x, GetEmail(x)))], static x => x.EmailEnvelope, tenant, ct);

    /// <summary>Contains the word SECRET, which must not appear anywhere outside the result of decryption.</summary>
    public static byte[] GetEmail(Profile profile) => Encoding.UTF8.GetBytes($"SECRET-{profile.Name}@example.invalid");

    public void Dispose() => _services.Dispose();
}
