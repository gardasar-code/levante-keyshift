namespace Levante.Keyshift.Tests.Samples;

/// <summary>
/// What the contract does not check: which code each failure gets, whether a retry makes sense and that messages contain nothing extra.
/// </summary>
public sealed class FailureTests
{
    [Fact]
    public async Task Should_Report_Transient_Failure_When_File_Is_Missing()
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        File.Delete(stand.KeysFile);

        await AssertFailsAsync(stand, wrapped, KeyshiftErrorCode.ProviderUnavailable, isTransient: true);

        // The adapter recovers by itself: a failure leaves no state in it.
        stand.Rotate();
        await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
    }

    [Fact]
    public async Task Should_Report_Unavailable_Key_When_Access_Is_Denied()
    {
        Assert.SkipWhen(OperatingSystem.IsWindows(), "Windows has no Unix file permissions.");
        Assert.SkipWhen(Environment.IsPrivilegedProcess, "Permissions do not stop root.");
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(stand.KeysFile, UnixFileMode.None);
        }

        await AssertFailsAsync(stand, wrapped, KeyshiftErrorCode.KeyUnavailable);
    }

    [Theory]
    [InlineData("profile-key")]
    [InlineData("profile-key:1:00")]
    [InlineData("profile-key:1:00\n")]
    [InlineData("profile-key:one:{0}\n")]
    [InlineData("profile-key:0:{0}\n")]
    [InlineData("profile-key:1:{0}")]
    [InlineData("profile-key:1:{1}\n")]
    [InlineData("profile-key:1:{0}\nprofile-key:1:{0}\n")]
    [InlineData("profile-key:1:{0}\nother")]
    public async Task Should_Reject_File_When_It_Is_Damaged(string content)
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        await File.WriteAllTextAsync(
            stand.KeysFile,
            content.Replace("{0}", new string('0', 64), StringComparison.Ordinal)
                .Replace("{1}", new string('x', 64), StringComparison.Ordinal),
            TestContext.Current.CancellationToken);

        await AssertFailsAsync(stand, wrapped, KeyshiftErrorCode.ProviderRejected);
    }

    [Fact]
    public async Task Should_Reject_File_When_It_Is_Too_Large()
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        await File.WriteAllBytesAsync(
            stand.KeysFile, new byte[(1024 * 1024) + 1], TestContext.Current.CancellationToken);

        await AssertFailsAsync(stand, wrapped, KeyshiftErrorCode.ProviderRejected);
    }

    /// <summary>The first name is not in the options, the second is, but the file has no such key.</summary>
    [Theory]
    [InlineData("missing")]
    [InlineData(KeyFileStand.AbsentKey)]
    public async Task Should_Report_Unavailable_Key_When_Key_Does_Not_Exist(string keyId)
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);

        await AssertFailsAsync(
            stand, wrapped, KeyshiftErrorCode.KeyUnavailable, context: KeyFileStand.Context with { KeyId = keyId });
    }

    /// <summary>The key file is missing, so an answer other than "unavailable" shows that the KMS was not called. 65 bytes is
    /// the valid length, but with the unknown format 0.</summary>
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(64)]
    [InlineData(66)]
    [InlineData(65)]
    public async Task Should_Reject_Without_Reading_File_When_Wrapped_Key_Is_Garbage(int length)
    {
        using var stand = new KeyFileStand();
        File.Delete(stand.KeysFile);

        await AssertFailsAsync(stand, new byte[length], KeyshiftErrorCode.ProviderRejected, isWrapChecked: false);
    }

    /// <summary>Format, version, nonce, encrypted key and tag: no byte can be changed unnoticed.</summary>
    [Fact]
    public async Task Should_Reject_Wrapped_Key_When_Any_Byte_Is_Changed()
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        for (var i = 0; i < wrapped.Length; i++)
        {
            var changed = wrapped.ToArray();
            changed[i] ^= 0x80;

            await AssertFailsAsync(stand, changed, KeyshiftErrorCode.ProviderRejected, isWrapChecked: false);
        }
    }

    /// <summary>The wrapping is tied to the key name too, even if two names have the same key value.</summary>
    [Fact]
    public async Task Should_Reject_Wrapped_Key_When_It_Belongs_To_Another_Name()
    {
        var ct = TestContext.Current.CancellationToken;
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, ct);
        var content = await File.ReadAllTextAsync(stand.KeysFile, ct);
        await File.AppendAllTextAsync(
            stand.KeysFile, content.Replace(KeyFileStand.Key, KeyFileStand.AbsentKey, StringComparison.Ordinal), ct);

        await AssertFailsAsync(
            stand,
            wrapped,
            KeyshiftErrorCode.ProviderRejected,
            context: KeyFileStand.Context with { KeyId = KeyFileStand.AbsentKey },
            isWrapChecked: false);
    }

    /// <summary>The version is authenticated by itself, not only through its key: here both versions have the same key.</summary>
    [Fact]
    public async Task Should_Reject_Wrapped_Key_When_Version_Is_Replaced()
    {
        var ct = TestContext.Current.CancellationToken;
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, ct);
        var content = await File.ReadAllTextAsync(stand.KeysFile, ct);
        await File.AppendAllTextAsync(stand.KeysFile, content.Replace(":1:", ":2:", StringComparison.Ordinal), ct);
        Assert.True((await stand.Provider.RewrapAsync(wrapped, KeyFileStand.Context, ct)).IsChanged);
        wrapped[4] = 2;

        await AssertFailsAsync(stand, wrapped, KeyshiftErrorCode.ProviderRejected, isWrapChecked: false);
    }

    /// <summary>A repeated nonce breaks AES-GCM, and nothing else shows it: the records stay readable.</summary>
    [Fact]
    public async Task Should_Use_New_Nonce_When_Key_Is_Wrapped()
    {
        using var stand = new KeyFileStand();

        var first = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);
        var second = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);

        Assert.NotEqual(first[5..17], second[5..17]);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(31)]
    public async Task Should_Throw_When_Binding_Has_Wrong_Length(int length)
    {
        using var stand = new KeyFileStand();
        var wrapped = await stand.WrapAsync(KeyFileStand.Context, TestContext.Current.CancellationToken);

        await Assert.ThrowsAsync<ArgumentException>(() => stand.Provider.RewrapAsync(
            wrapped, KeyFileStand.Context with { Binding = new byte[length] }, TestContext.Current.CancellationToken));
    }

    /// <summary>Checks a rewrap, an unwrap and, unless only the wrapped key is wrong, a wrap.</summary>
    private static async Task AssertFailsAsync(
        KeyFileStand stand,
        byte[] wrapped,
        KeyshiftErrorCode code,
        bool isTransient = false,
        WrapContext? context = null,
        bool isWrapChecked = true)
    {
        var ct = TestContext.Current.CancellationToken;
        var used = context ?? KeyFileStand.Context;
        List<Func<Task>> calls = [() => stand.Provider.RewrapAsync(wrapped, used, ct), () => stand.UnwrapAsync(wrapped, used, ct)];
        if (isWrapChecked)
        {
            calls.Add(() => stand.WrapAsync(used, ct));
        }

        foreach (var call in calls)
        {
            var exception = await Assert.ThrowsAsync<KeyProviderException>(call);
            Assert.Equal(code, exception.Code);
            Assert.Equal(isTransient, exception.IsTransient);

            // An inner exception of the file system would carry the path into the logs.
            Assert.Null(exception.InnerException);
            Assert.DoesNotContain(Path.GetFileName(stand.KeysFile), exception.Message, StringComparison.Ordinal);
            Assert.DoesNotContain(used.KeyId, exception.Message, StringComparison.Ordinal);
        }
    }
}
