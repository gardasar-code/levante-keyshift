**Русский** | [English](testing.md)

# Тестирование приложения

Большинству тестов Vault не нужен. Выбирайте по тому, что проверяете:

| Что проверяете | Что использовать |
|---|---|
| Ваш код шифрует, хранит и читает запись с верным контекстом и политикой | KMS в памяти и настоящий SDK |
| Ваш код реагирует на ошибку SDK | Заглушку `IEnvelopeEncryptor` |
| Права, сеть, имена ключей и токен | Настоящий Vault или OpenBao |

В примерах — xUnit v3 и класс, который защищает адрес почты. `TryDecryptAsync` возвращает `null`, если KMS временно недоступен, чтобы
страница открылась без адреса:

```csharp
using System.Text;
using Levante.Keyshift;

public sealed class EmailProtector(IEnvelopeEncryptor encryptor)
{
    public Task<byte[]> EncryptAsync(Guid tenantId, string profileId, string email, CancellationToken ct) =>
        encryptor.EncryptAsync(Encoding.UTF8.GetBytes(email), CreateContext(tenantId, profileId), ct);

    public async Task<string?> TryDecryptAsync(Guid tenantId, string profileId, byte[] envelope, CancellationToken ct)
    {
        try
        {
            using var email = await encryptor.DecryptAsync(envelope, CreateContext(tenantId, profileId), ct);
            return Encoding.UTF8.GetString(email.Span);
        }
        catch (KeyProviderException exception) when (exception.IsTransient)
        {
            // Запишите исключение в журнал: нет файла токена или неверный CA попадают сюда же и сами не пройдут.
            return null;
        }
    }

    private static EncryptionContext CreateContext(Guid tenantId, string profileId) =>
        EncryptionContext.Create(tenantId, "profile.email", profileId);
}
```

`null` означает «недоступен», а не «пусто»: не сохраняйте с ним форму, иначе сохранённый адрес пропадёт.

## KMS в памяти

`InMemoryKeyWrappingProvider` заменяет только KMS: шифрование, политики и проверки контекста настоящие. Проекту с тестами нужны
xUnit v3, ссылка на проект приложения и два пакета. В само приложение `Levante.Keyshift.Testing` не добавляйте:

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

- Чтобы проверить настройки приложения, передайте в `AddKeyshift` его раздел `appsettings.json` вместо политики в коде.
- Ключи живут в памяти провайдера. Чтобы прочитать сохранённую запись при другом запуске тестов, передайте в `AddKey` постоянные 32 байта.
- `RotateKey` создаёт новую версию ключа — для теста вашей миграции.
- Контекст проверяйте отдельно: запишите запись, измените тенанта, назначение или идентификатор записи и убедитесь, что чтение не
  удаётся. Для назначения добавьте вторую политику: иначе чтение отклонят из-за отсутствия политики, а не из-за контекста. Такой тест находит контейнеры, перепутанные между записями.

## Заглушка

Заглушка нужна для ошибок, которых KMS в памяти не создаёт. Результат чтения создаёт `SensitiveBuffer.CopyFrom`, а конструкторы
исключений открыты:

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

- Буфер освобождает вызывающий код, поэтому заглушка возвращает новый на каждый вызов.
- Не проверяйте заглушкой само шифрование: неверный контекст она примет без ошибки.
- Какие ошибки имеет смысл повторять, описано в разделе [«Ошибки»](reference/errors.ru.md).

## Что проверить с настоящим KMS

У KMS в памяти нет прав, сети и токена, поэтому проверьте на тестовом Vault или OpenBao, настроенном как рабочий:

- приложение пишет и читает со своим токеном, а не с токеном администратора;
- приложение запускается с рабочими настройками: адрес, CA, проверка отзыва, пространство имён, имена ключей;
- токен, который заменил Vault Agent, подхватывается без перезапуска;
- пока KMS недоступен, запись и чтение завершаются ошибкой, которую ждёт ваше приложение, а после его возвращения снова работают;
- после ротации ключа старые записи читаются, а миграция их обновляет;
- записи из резервной копии читаются с ключами того KMS, который действительно останется у вас после сбоя.

Часть этого — замену токена, сбой, ротацию и миграцию — можно попробовать на готовом стенде:
[Samples.PackageTrial](https://github.com/gardasar-code/levante-keyshift/blob/main/samples/Samples.PackageTrial/README.ru.md).

Если вы пишете адаптер для другого KMS, запустите и [контракт адаптера](architecture/overview.ru.md#свой-адаптер).
