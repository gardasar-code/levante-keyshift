[Русский](testing.ru.md) | **English**

# Testing your application

Most tests do not need Vault. Choose by what you check:

| What you check | What to use |
|---|---|
| Your code encrypts, stores and reads a record, with the right context and policy | The in-memory KMS and the real SDK |
| Your code reacts to an error of the SDK | A test double of `IEnvelopeEncryptor` |
| Permissions, network, key names and the token | A real Vault or OpenBao |

The examples use xUnit v3 and a class that protects an email:

```csharp
using System.Text;
using Levante.Keyshift;

public sealed class EmailProtector(IEnvelopeEncryptor encryptor)
{
    public Task<byte[]> EncryptAsync(Guid tenantId, string profileId, string email, CancellationToken ct) =>
        encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, profileId), ct);

    /// <summary>Returns nothing when the KMS is temporarily unavailable, so that the page opens without the email.</summary>
    public async Task<string?> TryDecryptAsync(Guid tenantId, string profileId, byte[] envelope, CancellationToken ct)
    {
        try
        {
            using var email = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, profileId), ct);
            return Encoding.UTF8.GetString(email.Span);
        }
        catch (KeyProviderException exception) when (exception.IsTransient)
        {
            // Log the exception here: a missing token file or a wrong CA gets here too and does not go away by itself.
            return null;
        }
    }

    private static EncryptionContext CreateContext(Guid tenantId, string profileId) =>
        EncryptionContext.Create(tenantId, "profile.email", profileId);
}
```

`null` means "unavailable", not "empty": do not save the form with it, or the stored email will be lost.

## The in-memory KMS

`InMemoryKeyWrappingProvider` replaces only the KMS: encryption, policies and checks of the context are real. The test project needs
xUnit v3, a reference to the project of the application and two packages. Never add `Levante.Keyshift.Testing` to the application itself:

```bash
dotnet add package Microsoft.Extensions.DependencyInjection
dotnet add package Levante.Keyshift.Testing
```

```csharp
using Levante.Keyshift;
using Levante.Keyshift.Testing;
using Microsoft.Extensions.DependencyInjection;
using Xunit;

public sealed class EmailProtectorTests : IDisposable
{
    private readonly ServiceProvider _services = new ServiceCollection()
        .AddSingleton<IKeyWrappingProvider>(new InMemoryKeyWrappingProvider("vault-a").AddKey("profile-key"))
        .AddKeyshift(options => options.Policies.Add(new PolicyOptions
        {
            Purpose = "profile.email",
            Write = new RouteOptions { ProviderId = "vault-a", KeyId = "profile-key" },
        }))
        .AddSingleton<EmailProtector>()
        .BuildServiceProvider();

    private EmailProtector Protector => _services.GetRequiredService<EmailProtector>();

    [Fact]
    public async Task Reads_what_it_wrote()
    {
        var ct = TestContext.Current.CancellationToken;
        var tenant = Guid.NewGuid();

        var envelope = await Protector.EncryptAsync(tenant, "profile-1", "user@example.com", ct);

        Assert.Equal("user@example.com", await Protector.TryDecryptAsync(tenant, "profile-1", envelope, ct));
    }

    [Fact]
    public async Task Does_not_read_a_record_of_another_profile()
    {
        var ct = TestContext.Current.CancellationToken;
        var tenant = Guid.NewGuid();
        var envelope = await Protector.EncryptAsync(tenant, "profile-1", "user@example.com", ct);

        await Assert.ThrowsAnyAsync<KeyshiftException>(() => Protector.TryDecryptAsync(tenant, "profile-2", envelope, ct));
    }

    public void Dispose() => _services.Dispose();
}
```

- To check the settings of the application, pass its section of `appsettings.json` to `AddKeyshift` instead of the policy in code.
- The keys live in the memory of the provider. To read a stored record in another test run, pass 32 fixed bytes to `AddKey`.
- `RotateKey` creates a new version of a key, for a test of your migration.
- Test the context separately: write a record, change the tenant, the purpose or the record id, and check that reading fails. For the
  purpose add a second policy, otherwise the read is refused because there is no policy, not because of the context. An envelope that is swapped between records is the mistake such a test finds.

## A test double

A double is for errors that the in-memory KMS does not produce. `SensitiveBuffer.CopyFrom` creates the result of a read, and the
constructors of the exceptions are public:

```csharp
using Levante.Keyshift;
using System.Buffers;
using System.Text;
using Xunit;

public sealed class EmailProtectorFailureTests
{
    [Fact]
    public async Task Returns_nothing_when_the_KMS_is_unavailable()
    {
        var failure = new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "test", isTransient: true);
        var protector = new EmailProtector(new EncryptorStub(() => throw failure));

        Assert.Null(await protector.TryDecryptAsync(Guid.NewGuid(), "profile-1", [1], TestContext.Current.CancellationToken));
    }

    [Fact]
    public async Task Returns_the_email()
    {
        var protector = new EmailProtector(
            new EncryptorStub(() => SensitiveBuffer.CopyFrom(Encoding.UTF8.GetBytes("user@example.com"))));

        Assert.Equal(
            "user@example.com",
            await protector.TryDecryptAsync(Guid.NewGuid(), "profile-1", [1], TestContext.Current.CancellationToken));
    }

    private sealed class EncryptorStub(Func<SensitiveBuffer> decrypt) : IEnvelopeEncryptor
    {
        public Task<SensitiveBuffer> DecryptAsync(
            ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default) =>
            Task.FromResult(decrypt());

        public Task<byte[]> EncryptAsync(
            ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<int> EncryptAsync(
            ReadOnlyMemory<byte> plaintext,
            EncryptionContext context,
            IBufferWriter<byte> destination,
            CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public Task<DecryptBatchResult> DecryptBatchAsync(
            IReadOnlyList<EnvelopeBatchItem> items, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public int GetMaxEnvelopeSize(int plaintextLength) => throw new NotSupportedException();
    }
}
```

- The caller disposes the buffer, so a double returns a new one for each call.
- Do not check encryption with a double: it accepts a wrong context without an error.
- Which errors make sense to repeat is described in [Errors](reference/errors.md).

## What to check with a real KMS

The in-memory KMS has no permissions, network or token, so run these checks against a test Vault or OpenBao, set up like the production one:

- the application reads and writes with its own token, not with an administrator's;
- the application starts with the production settings: address, CA, revocation check, namespace, key names;
- a token that Vault Agent replaced is picked up without a restart;
- while the KMS is down, writes and reads fail with the error your application expects, and work again after it returns;
- after a rotation of the key old records are read, and the migration updates them;
- records restored from a backup are read with the keys of the KMS you will really have after a failure.

A part of this, namely a replaced token, an outage, a rotation and a migration, can be tried on a ready stand:
[Samples.PackageTrial](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.PackageTrial/README.md).

If you write an adapter for another KMS, also run the [adapter contract](architecture/overview.md#your-own-adapter).
