using System.Buffers;
using Levante.Keyshift.Format;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Core;

public sealed class EnvelopeEncryptorTests : IDisposable
{
    private readonly TestKeyshift _keyshift = new();

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private static EncryptionContext Context => TestKeyshift.Context;

    public void Dispose() => _keyshift.Dispose();

    [Theory]
    [Trait("Acceptance", "T02")]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(EnvelopeFormat.MaxPlaintextSize)]
    public async Task Should_Round_Trip_When_Size_Is_Within_Limit(int size)
    {
        var plaintext = new byte[size];
        plaintext.AsSpan().Fill(0x5A);

        var envelope = await _keyshift.Encryptor.EncryptAsync(plaintext, Context, Ct);
        using var decrypted = await _keyshift.Encryptor.DecryptAsync(envelope, Context, Ct);

        Assert.True(plaintext.AsSpan().SequenceEqual(decrypted.Span));
        Assert.True(EnvelopeFormat.IsEnvelope(envelope));
        Assert.InRange(envelope.Length, size, _keyshift.Encryptor.GetMaxEnvelopeSize(size));
    }

    [Fact]
    [Trait("Acceptance", "T02")]
    public async Task Should_Reject_Before_Kms_When_Size_Exceeds_Limit()
    {
        var plaintext = new byte[EnvelopeFormat.MaxPlaintextSize + 1];

        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => _keyshift.Encryptor.EncryptAsync(plaintext, Context, Ct));

        Assert.Equal(0, _keyshift.KmsA.Calls);
    }

    [Fact]
    public async Task Should_Apply_Lower_Limit_Only_To_Writes_When_Policy_Sets_It()
    {
        var limit = 100;
        using var keyshift = new TestKeyshift(options =>
        {
            var policy = TestKeyshift.CreatePolicy("kms-a");
            policy.MaxPlaintextSize = limit;
            options.Policies.Add(policy);
        });

        Assert.NotEmpty(await keyshift.Encryptor.EncryptAsync(new byte[limit], Context, Ct));
        await Assert.ThrowsAsync<KeyshiftPolicyException>(
            () => keyshift.Encryptor.EncryptAsync(new byte[limit + 1], Context, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T03")]
    public async Task Should_Use_Independent_Keys_When_Same_Object_Is_Written_Twice()
    {
        var first = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        var second = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        var (a, b) = (EnvelopeReader.Read(first), EnvelopeReader.Read(second));

        Assert.NotEqual(first[a.WrappedKey], second[b.WrappedKey]);
        Assert.NotEqual(first[a.Nonce], second[b.Nonce]);
        Assert.NotEqual(first[a.Ciphertext], second[b.Ciphertext]);
        Assert.NotEqual(first[a.Commitment], second[b.Commitment]);
        foreach (var envelope in new[] { first, second })
        {
            using var decrypted = await _keyshift.Encryptor.DecryptAsync(envelope, Context, Ct);
            Assert.Equal("data"u8, decrypted.Span);
        }
    }

    [Fact]
    [Trait("Acceptance", "T04")]
    public async Task Should_Reject_When_Tenant_Or_Resource_Differs()
    {
        var envelope = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        EncryptionContext[] contexts =
        [
            EncryptionContext.Create(Guid.NewGuid(), Context.Purpose, Context.ResourceId),
            EncryptionContext.Create(Context.TenantId, Context.Purpose, "obj-n-42"),
        ];

        foreach (var context in contexts)
        {
            // kms-a binds the wrap to the context, so it is the KMS that rejects.
            var error = await Assert.ThrowsAsync<KeyProviderException>(
                () => _keyshift.Encryptor.DecryptAsync(envelope, context, Ct));
            Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
        }
    }

    [Fact]
    [Trait("Acceptance", "T04")]
    public async Task Should_Reject_By_Local_Check_When_Kms_Does_Not_Bind_Context()
    {
        using var keyshift = new TestKeyshift(static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-b")));
        var envelope = await keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        var other = EncryptionContext.Create(Guid.NewGuid(), Context.Purpose, Context.ResourceId);

        await Assert.ThrowsAsync<EnvelopeAuthenticationException>(
            () => keyshift.Encryptor.DecryptAsync(envelope, other, Ct));
        Assert.Empty(keyshift.KmsB.LastBinding);
    }

    [Fact]
    [Trait("Acceptance", "T04")]
    public async Task Should_Reject_Before_Kms_When_Purpose_Is_Not_Allowed()
    {
        var envelope = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        var calls = _keyshift.KmsA.Calls;
        var other = EncryptionContext.Create(Context.TenantId, "profile.phone", Context.ResourceId);

        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => _keyshift.Encryptor.DecryptAsync(envelope, other, Ct));
        await Assert.ThrowsAsync<KeyshiftPolicyException>(
            () => _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), other, Ct));

        Assert.Equal(calls, _keyshift.KmsA.Calls);
    }

    [Theory]
    [Trait("Acceptance", "T04")]
    [InlineData("ciphertext")]
    [InlineData("tag")]
    [InlineData("nonce")]
    [InlineData("commitment")]
    public async Task Should_Reject_When_Protected_Field_Is_Changed(string field)
    {
        var envelope = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        var layout = EnvelopeReader.Read(envelope);
        var range = field switch
        {
            "ciphertext" => layout.Ciphertext,
            "tag" => layout.Tag,
            "nonce" => layout.Nonce,
            _ => layout.Commitment,
        };
        envelope[range.Start] ^= 1;

        var error = await Assert.ThrowsAsync<EnvelopeAuthenticationException>(
            () => _keyshift.Encryptor.DecryptAsync(envelope, Context, Ct));

        Assert.Equal(KeyshiftErrorCode.AuthenticationFailed, error.Code);
        AssertCleared(_keyshift.KmsA.LastKey);
    }

    [Fact]
    [Trait("Acceptance", "T05")]
    public async Task Should_Not_Call_Kms_When_Envelope_Is_Malformed()
    {
        var envelope = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        var calls = _keyshift.KmsA.Calls;
        byte[][] malformed = [[], envelope[..^1], [.. envelope, 0], [.. envelope, 0x08, 0x01], envelope[4..]];

        foreach (var item in malformed)
        {
            await Assert.ThrowsAsync<EnvelopeFormatException>(() => _keyshift.Encryptor.DecryptAsync(item, Context, Ct));
            await Assert.ThrowsAsync<EnvelopeFormatException>(() => _keyshift.Migrator.MigrateAsync(item, Context, Ct));
        }

        Assert.Equal(calls, _keyshift.KmsA.Calls);
    }

    [Theory]
    [Trait("Acceptance", "T06")]
    [InlineData("kms-b", TestKeyshift.Key)]
    [InlineData("kms-z", TestKeyshift.Key)]
    [InlineData("kms-a", "other-key")]
    public async Task Should_Reject_Before_Kms_When_Route_Is_Not_Allowed(string providerId, string keyId)
    {
        var envelope = new byte[EnvelopeWriter.GetSize(providerId.Length, keyId.Length, 80, 4)];
        EnvelopeWriter.WriteFrame(
            envelope,
            EnvelopeFormat.Aes256Gcm,
            System.Text.Encoding.ASCII.GetBytes(providerId),
            System.Text.Encoding.ASCII.GetBytes(keyId),
            new byte[80],
            4);

        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => _keyshift.Encryptor.DecryptAsync(envelope, Context, Ct));
        await Assert.ThrowsAsync<KeyshiftPolicyException>(() => _keyshift.Migrator.MigrateAsync(envelope, Context, Ct));

        Assert.Equal(0, _keyshift.KmsA.Calls + _keyshift.KmsB.Calls);
    }

    [Fact]
    [Trait("Acceptance", "T06")]
    public async Task Should_Not_Combine_Pairs_When_Policy_Allows_Two_Different_Routes()
    {
        // (kms-a, other-key) and (kms-b, profile-key) are allowed, but not their cross combinations.
        using var keyshift = new TestKeyshift(static options =>
        {
            var policy = TestKeyshift.CreatePolicy("kms-a", "kms-b");
            policy.Write!.KeyId = "other-key";
            options.Policies.Add(policy);
        });
        var foreign = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);

        var refused = await Assert.ThrowsAsync<KeyshiftPolicyException>(() => keyshift.Encryptor.DecryptAsync(foreign, Context, Ct));
        Assert.Contains("the envelope route is not allowed", refused.Message, StringComparison.Ordinal);
    }

    [Fact]
    [Trait("Acceptance", "T07")]
    public async Task Should_Not_Return_Plaintext_When_Wrapped_Key_Comes_From_Another_Record()
    {
        using var keyshift = new TestKeyshift(static x => x.Policies.Add(TestKeyshift.CreatePolicy("kms-b")));
        var first = await keyshift.Encryptor.EncryptAsync("first"u8.ToArray(), Context, Ct);
        var second = await keyshift.Encryptor.EncryptAsync("other"u8.ToArray(), Context, Ct);
        second[EnvelopeReader.Read(second).WrappedKey].CopyTo(first.AsSpan(EnvelopeReader.Read(first).WrappedKey));

        await Assert.ThrowsAsync<EnvelopeAuthenticationException>(
            () => keyshift.Encryptor.DecryptAsync(first, Context, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T07")]
    public async Task Should_Bind_Wrapped_Key_To_Context_When_Provider_Supports_It()
    {
        await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);

        Assert.Equal(
            Crypto.AssociatedData.Create(Context, EnvelopeFormat.Aes256Gcm).ComputeBinding(), _keyshift.KmsA.LastBinding);
    }

    [Fact]
    public async Task Should_Write_To_Caller_Buffer_When_Destination_Is_Given()
    {
        var destination = new ArrayBufferWriter<byte>();
        destination.Write("prefix"u8);

        var written = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, destination, Ct);
        using var decrypted = await _keyshift.Encryptor.DecryptAsync(destination.WrittenMemory[6..], Context, Ct);

        Assert.Equal(written + 6, destination.WrittenCount);
        Assert.Equal("data"u8, decrypted.Span);
    }

    [Fact]
    public async Task Should_Leave_Destination_Untouched_When_Kms_Fails()
    {
        var destination = new ArrayBufferWriter<byte>();
        _keyshift.KmsA.Before = static _ => throw new KeyProviderException(KeyshiftErrorCode.ProviderUnavailable, "no connection", true);

        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, destination, Ct));

        Assert.True(error.IsTransient);
        Assert.Equal(0, destination.WrittenCount);
        AssertCleared(_keyshift.KmsA.LastKey);
    }

    [Fact]
    public async Task Should_Translate_Failures_When_Provider_Misbehaves()
    {
        var expectations = new (Func<CancellationToken, Task> Before, KeyshiftErrorCode Code, bool IsTransient)[]
        {
            (static _ => throw new InvalidOperationException("failure"), KeyshiftErrorCode.ProviderRejected, false),
            (static _ => throw new TaskCanceledException(), KeyshiftErrorCode.ProviderTimeout, true),
        };

        foreach (var (before, code, isTransient) in expectations)
        {
            _keyshift.KmsA.Before = before;
            var error = await Assert.ThrowsAsync<KeyProviderException>(
                () => _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct));
            Assert.Equal((code, isTransient), (error.Code, error.IsTransient));
        }
    }

    [Theory]
    [InlineData(false, KeyshiftErrorCode.ProviderRejected)]
    [InlineData(true, KeyshiftErrorCode.ProviderTimeout)]
    public async Task Should_Reject_And_Clear_Key_When_Provider_Does_Not_Write_It_Or_Fails_After_That(
        bool isWritten, KeyshiftErrorCode code)
    {
        SecretKey? key = null;
        var provider = new UnwrapOverrideProvider(_keyshift.InnerA, x =>
        {
            key = x;
            if (isWritten)
            {
                x.Import([.. Enumerable.Repeat((byte)0xAB, SecretKey.Size)]);
                throw new TaskCanceledException();
            }
        });
        using var services = TestKeyshift.CreateServices([provider], static x => x.AddKeyshift(TestKeyshift.WriteToA));
        var encryptor = services.GetRequiredService<IEnvelopeEncryptor>();
        var envelope = await encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => encryptor.DecryptAsync(envelope, Context, Ct));

        Assert.Equal(code, error.Code);
        AssertCleared(key);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(16_385)]
    public async Task Should_Reject_When_Provider_Returns_Wrapped_Key_Of_Invalid_Size(int size)
    {
        _keyshift.KmsA.ChangeWrapped = _ => new byte[size];

        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
    }

    [Fact]
    public async Task Should_Fit_Maximum_Size_When_Wrapped_Key_Is_Largest()
    {
        _keyshift.KmsA.ChangeWrapped = static _ => new byte[16_384];

        var envelope = await _keyshift.Encryptor.EncryptAsync(new byte[1000], Context, Ct);

        Assert.InRange(envelope.Length, 1000 + 16_384, _keyshift.Encryptor.GetMaxEnvelopeSize(1000));
        Assert.True(_keyshift.Encryptor.GetMaxEnvelopeSize(EnvelopeFormat.MaxPlaintextSize) <= EnvelopeFormat.MaxEnvelopeSize);
        Assert.Throws<ArgumentOutOfRangeException>(() => _keyshift.Encryptor.GetMaxEnvelopeSize(-1));
        Assert.Throws<ArgumentOutOfRangeException>(
            () => _keyshift.Encryptor.GetMaxEnvelopeSize(EnvelopeFormat.MaxPlaintextSize + 1));
    }

    [Fact]
    [Trait("Acceptance", "T08")]
    public async Task Should_Propagate_Cancellation_And_Clear_Key_When_Caller_Cancels()
    {
        using var source = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        _keyshift.KmsA.Before = async ct =>
        {
            await source.CancelAsync();
            await Task.Delay(Timeout.Infinite, ct);
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, source.Token));

        AssertCleared(_keyshift.KmsA.LastKey);
    }

    [Fact]
    public async Task Should_Report_Argument_Error_When_Context_Is_Default()
    {
        await Assert.ThrowsAsync<ArgumentException>(() => _keyshift.Encryptor.EncryptAsync(new byte[1], default, Ct));
    }

    [Fact]
    [Trait("Acceptance", "T15")]
    public async Task Should_Clear_Data_Key_When_Operation_Completes()
    {
        var envelope = await _keyshift.Encryptor.EncryptAsync("data"u8.ToArray(), Context, Ct);
        AssertCleared(_keyshift.KmsA.LastKey);

        using var decrypted = await _keyshift.Encryptor.DecryptAsync(envelope, Context, Ct);
        AssertCleared(_keyshift.KmsA.LastKey);
    }

    private static void AssertCleared(SecretKey? key)
    {
        Assert.NotNull(key);
        Assert.False(key.DangerousGetBuffer().ContainsAnyExcept((byte)0));
    }
}
