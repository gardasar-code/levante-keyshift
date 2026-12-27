using System.Text;
using System.Transactions;
using Levante.Keyshift.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using NSubstitute;
using static Levante.Keyshift.Tests.EntityFrameworkCore.TestEncryption;

namespace Levante.Keyshift.Tests.EntityFrameworkCore;

public sealed class EntityEncryptorTests : IDisposable
{
    private readonly TestEncryption _sdk = new();
    private readonly TestDbContext _db = OfflineDatabase.Create();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose()
    {
        _db.Dispose();
        _sdk.Dispose();
    }

    [Theory]
    [InlineData(0, 0)]
    [InlineData(1, 1)]
    [InlineData(128, 1)]
    [InlineData(129, 2)]
    [InlineData(300, 3)]
    public async Task Should_Call_Kms_Once_Per_Batch_When_List_Has_Any_Length(int count, int calls)
    {
        var profiles = await AddEncryptedAsync(count);
        Assert.Equal(calls, _sdk.Kms.TakeCalls());

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        Assert.Equal(calls, _sdk.Kms.TakeCalls());
        Assert.Equal(profiles, result.Select(static x => x.Entity));
        Assert.Equal(profiles.Select(static x => Encoding.UTF8.GetString(GetEmail(x))), result.Select(static x => GetText(x.Plaintext)));
    }

    [Fact]
    public async Task Should_Split_List_When_Data_Exceeds_Size_Of_Batch()
    {
        var profiles = Add(5);
        var data = new byte[15 * 1024 * 1024];
        await _sdk.Entities.EncryptAsync(
            _db, [.. profiles.Select(x => new EntityPlaintext<Profile>(x, data))], static x => x.EmailEnvelope, Tenant, Ct);
        Assert.Equal(3, _sdk.Kms.TakeCalls());

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        Assert.Equal(3, _sdk.Kms.TakeCalls());
        Assert.All(result, x => Assert.Equal(data.Length, x.Plaintext!.Span.Length));
    }

    /// <summary>The rule is a part of the stored data. If this test fails, old records cannot be read.</summary>
    [Fact]
    public async Task Should_Use_Permanent_Object_Id_When_Key_Has_Any_Supported_Type()
    {
        var profile = new Profile { Id = Guid.Parse("ABCDEF01-2345-6789-ABCD-EF0123456789"), TenantId = Tenant };
        var number = new IdentityRecord { Id = -1234567, TenantId = Tenant };
        var longNumber = new HiLoRecord { Id = 9876543210, TenantId = Tenant };
        var name = new NamedRecord { Code = "Код 1", TenantId = Tenant };
        await _sdk.Entities.EncryptAsync<Profile>(_db, [new(profile, GetEmail(profile))], static x => x.EmailEnvelope, Tenant, Ct);
        await _sdk.Entities.EncryptAsync<IdentityRecord>(_db, [new(number, new byte[] { 1 })], static x => x.Secret, Tenant, Ct);
        await _sdk.Entities.EncryptAsync<HiLoRecord>(_db, [new(longNumber, new byte[] { 1 })], static x => x.Secret, Tenant, Ct);
        await _sdk.Entities.EncryptAsync<NamedRecord>(_db, [new(name, new byte[] { 1 })], static x => x.Secret, Tenant, Ct);

        await AssertBoundAsync(profile.EmailEnvelope, "profile.email", "abcdef01-2345-6789-abcd-ef0123456789");
        await AssertBoundAsync(number.Secret, "identity.secret", "-1234567");
        await AssertBoundAsync(longNumber.Secret, "hilo.secret", "9876543210");
        await AssertBoundAsync(name.Secret, "named.secret", "Код 1");
    }

    [Fact]
    public async Task Should_Report_Error_Of_One_Entity_When_Envelope_Belongs_To_Another()
    {
        var profiles = await AddEncryptedAsync(3);
        profiles[1].EmailEnvelope = profiles[0].EmailEnvelope;

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        Assert.Equal([true, false, true], result.Select(static x => x.IsSuccess));
        Assert.NotNull(result[1].Error);
        Assert.Null(result[1].Plaintext);
    }

    [Fact]
    public async Task Should_Report_Error_When_Envelope_Is_Moved_To_Another_Property()
    {
        var profiles = await AddEncryptedAsync(1);
        profiles[0].PhoneEnvelope = profiles[0].EmailEnvelope;

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.PhoneEnvelope, Tenant, Ct);

        Assert.False(result[0].IsSuccess);
    }

    /// <summary>A value over 32 MiB is over the limit of a whole batch, but must not take the other rows with it.</summary>
    [Fact]
    public async Task Should_Report_Error_Of_One_Entity_When_Its_Value_Is_Huge()
    {
        var profiles = await AddEncryptedAsync(3);
        profiles[1].EmailEnvelope = new byte[33 * 1024 * 1024];

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        Assert.Equal([true, false, true], result.Select(static x => x.IsSuccess));
        Assert.Equal(KeyshiftErrorCode.InvalidEnvelope, result[1].Error!.Code);
    }

    [Theory]
    [InlineData(17)]
    [InlineData(33)]
    public async Task Should_Throw_Error_Of_Core_When_Plaintext_Is_Huge(int megabytes)
    {
        var profiles = Add(1);

        var error = await Assert.ThrowsAnyAsync<KeyshiftException>(() => _sdk.Entities.EncryptAsync<Profile>(
            _db, [new(profiles[0], new byte[megabytes * 1024 * 1024])], static x => x.EmailEnvelope, Tenant, Ct));

        Assert.Equal(KeyshiftErrorCode.PolicyViolation, error.Code);
        Assert.Null(profiles[0].EmailEnvelope);
        Assert.Equal(0, _sdk.Kms.TakeCalls());
    }

    [Fact]
    public async Task Should_Not_Call_Kms_Again_When_It_Is_Unavailable()
    {
        var profiles = await AddEncryptedAsync(400);
        _sdk.Kms.TakeCalls();
        _sdk.Kms.FailingCall = 2;
        profiles[399].EmailEnvelope = [1, 2, 3];

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        Assert.Equal(2, _sdk.Kms.TakeCalls());
        Assert.All(result.Take(128), static x => Assert.True(x.IsSuccess));
        Assert.All(result.Skip(128).Take(271), static x => Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, x.Error!.Code));
        Assert.Equal(KeyshiftErrorCode.InvalidEnvelope, result[399].Error!.Code);
        Assert.Equal(profiles, result.Select(static x => x.Entity));
    }

    [Fact]
    public async Task Should_Return_Neither_Data_Nor_Error_When_Envelope_Is_Null()
    {
        var profiles = await AddEncryptedAsync(3);
        profiles[1].EmailEnvelope = null;

        using var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        Assert.Equal([true, true, true], result.Select(static x => x.IsSuccess));
        Assert.Null(result[1].Plaintext);
        Assert.Equal(Encoding.UTF8.GetString(GetEmail(profiles[2])), GetText(result[2].Plaintext));
    }

    [Fact]
    public async Task Should_Zero_All_Data_When_Result_Is_Disposed()
    {
        var profiles = await AddEncryptedAsync(130);
        var result = await _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct);

        result.Dispose();

        Assert.All(result, static x => Assert.Throws<ObjectDisposedException>(() => x.Plaintext!.Span.Length));
    }

    [Fact]
    public async Task Should_Change_No_Entity_When_Second_Batch_Fails()
    {
        var profiles = Add(200);
        _sdk.Kms.FailingCall = 2;

        var error = await Assert.ThrowsAnyAsync<KeyshiftException>(() => _sdk.EncryptEmailsAsync(_db, profiles, Tenant, Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
        Assert.All(profiles, static x => Assert.Null(x.EmailEnvelope));
    }

    [Fact]
    public async Task Should_Dispose_Finished_Data_When_Operation_Is_Cancelled()
    {
        var profiles = await AddEncryptedAsync(200);
        DecryptBatchResult? finished = null;
        var encryptor = Substitute.For<IEnvelopeEncryptor>();
        encryptor.DecryptBatchAsync(Arg.Any<IReadOnlyList<EnvelopeBatchItem>>(), Arg.Any<CancellationToken>()).Returns(
            async x => finished = finished is null
                ? await _sdk.Encryptor.DecryptBatchAsync(x.Arg<IReadOnlyList<EnvelopeBatchItem>>(), Ct)
                : throw new OperationCanceledException());

        await Assert.ThrowsAsync<OperationCanceledException>(() => new EntityEncryptor(encryptor)
            .DecryptAsync(_db, profiles, static x => x.EmailEnvelope, Tenant, Ct));

        Assert.Equal(128, finished!.Count);
        Assert.All(finished, static x => Assert.Throws<ObjectDisposedException>(() => x.Plaintext!.Span.Length));
    }

    [Fact]
    public async Task Should_Refuse_Before_Kms_When_Entity_Belongs_To_Another_Tenant()
    {
        var profiles = await AddEncryptedAsync(3);
        _sdk.Kms.TakeCalls();
        profiles.Add(new Profile { Id = Guid.NewGuid(), TenantId = OtherTenant, EmailEnvelope = profiles[0].EmailEnvelope });

        await AssertRefusedAsync("LKS5506", profiles, Tenant);
    }

    [Fact]
    public async Task Should_Refuse_Before_Kms_When_Database_Creates_Key()
    {
        var record = new IdentityRecord { TenantId = Tenant };
        _db.Add(record);

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sdk.Entities.EncryptAsync<IdentityRecord>(_db, [new(record, new byte[] { 1 })], static x => x.Secret, Tenant, Ct));

        Assert.StartsWith("LKS5505", error.Message, StringComparison.Ordinal);
        Assert.Equal(0, _sdk.Kms.TakeCalls());
    }

    [Fact]
    public async Task Should_Refuse_Before_Kms_When_New_Entity_Is_Not_Added() =>
        await AssertRefusedAsync("LKS5505", [new Profile { TenantId = Tenant }], Tenant);

    [Fact]
    public async Task Should_Refuse_Before_Kms_When_Transaction_Scope_Is_Open()
    {
        var profiles = await AddEncryptedAsync(1);
        _sdk.Kms.TakeCalls();
        using var scope = new TransactionScope(TransactionScopeAsyncFlowOption.Enabled);

        await AssertRefusedAsync("LKS5504", profiles, Tenant);
    }

    [Fact]
    public async Task Should_Refuse_When_Property_Is_Not_Envelope()
    {
        var record = new IdentityRecord { Id = 1, TenantId = Tenant };

        var error = await Assert.ThrowsAsync<ArgumentException>(
            () => _sdk.Entities.EncryptAsync<IdentityRecord>(_db, [new(record, new byte[] { 1 })], static x => x.Plain, Tenant, Ct));

        Assert.StartsWith("LKS5501", error.Message, StringComparison.Ordinal);
    }

    /// <summary>The key can be changed after <c>HasEnvelope</c>, when the model itself no longer checks it.</summary>
    [Fact]
    public async Task Should_Refuse_When_Key_Becomes_Composite_After_Mapping()
    {
        using var db = new LateKeyContext(new DbContextOptionsBuilder<LateKeyContext>().UseNpgsql("Host=127.0.0.1;Port=1").Options);
        var profile = new Profile { Id = Guid.NewGuid(), TenantId = Tenant };

        var error = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sdk.Entities.EncryptAsync<Profile>(db, [new(profile, new byte[] { 1 })], static x => x.EmailEnvelope, Tenant, Ct));

        Assert.StartsWith("LKS5502", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Should_Reject_Null_When_Test_Double_Is_Created() =>
        Assert.Throws<ArgumentException>(static () => new DecryptedEntities<Profile>([null!]));

    private async Task AssertRefusedAsync(string code, IReadOnlyList<Profile> profiles, Guid tenant)
    {
        var decrypt = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sdk.Entities.DecryptAsync(_db, profiles, static x => x.EmailEnvelope, tenant, Ct));
        var encrypt = await Assert.ThrowsAsync<InvalidOperationException>(
            () => _sdk.EncryptEmailsAsync(_db, profiles, tenant, Ct));

        Assert.StartsWith(code, decrypt.Message, StringComparison.Ordinal);
        Assert.StartsWith(code, encrypt.Message, StringComparison.Ordinal);
        Assert.Equal(0, _sdk.Kms.TakeCalls());
    }

    private async Task AssertBoundAsync(byte[]? envelope, string purpose, string resourceId)
    {
        using var data = await _sdk.Encryptor.DecryptAsync(envelope, EncryptionContext.Create(Tenant, purpose, resourceId), Ct);
        Assert.NotEqual(0, data.Span.Length);
    }

    private List<Profile> Add(int count)
    {
        var profiles = Enumerable.Range(0, count).Select(static x => new Profile { TenantId = Tenant, Name = $"n{x}" }).ToList();
        _db.AddRange(profiles);
        return profiles;
    }

    private async Task<List<Profile>> AddEncryptedAsync(int count)
    {
        var profiles = Add(count);
        await _sdk.EncryptEmailsAsync(_db, profiles, Tenant, Ct);
        return profiles;
    }

    private sealed class LateKeyContext(DbContextOptions<LateKeyContext> options) : DbContext(options)
    {
        protected override void OnModelCreating(ModelBuilder modelBuilder)
        {
            modelBuilder.Entity<Profile>().HasEnvelope(static x => x.EmailEnvelope, "profile.email", static x => x.TenantId);
            modelBuilder.Entity<Profile>().HasKey(static x => new { x.TenantId, x.Id });
        }
    }
}
