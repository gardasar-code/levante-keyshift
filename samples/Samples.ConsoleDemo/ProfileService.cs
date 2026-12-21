using System.Text;

namespace Levante.Keyshift.Samples.ConsoleDemo;

/// <summary>Бизнес-код. Не знает ни алгоритма, ни KMS, ни имени ключа.</summary>
internal sealed class ProfileService(IEnvelopeEncryptor encryptor)
{
    private const string Purpose = "profile.email";

    public static EncryptionContext CreateContext(Guid tenantId, string profileId) =>
        EncryptionContext.Create(tenantId, Purpose, profileId);

    public Task<byte[]> ProtectEmailAsync(Guid tenantId, string profileId, string email, CancellationToken cancellationToken) =>
        encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, profileId), cancellationToken);

    public async Task<string> ReadEmailAsync(
        Guid tenantId, string profileId, ReadOnlyMemory<byte> envelope, CancellationToken cancellationToken)
    {
        using var email = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, profileId), cancellationToken);
        return Encoding.UTF8.GetString(email.Span);
    }
}
