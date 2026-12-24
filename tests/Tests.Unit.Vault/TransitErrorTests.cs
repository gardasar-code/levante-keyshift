using System.Net;
using System.Security.Cryptography;
using Levante.Keyshift.Tests.Shared.Vault;
using Microsoft.AspNetCore.Http;

namespace Levante.Keyshift.Tests.Unit.Vault;

[Trait("Acceptance", "T08")]
public sealed class TransitErrorTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData(302, KeyshiftErrorCode.ProviderRejected, false, 1)]
    [InlineData(400, KeyshiftErrorCode.ProviderRejected, false, 1)]
    [InlineData(403, KeyshiftErrorCode.KeyUnavailable, false, 1)]
    [InlineData(404, KeyshiftErrorCode.KeyUnavailable, false, 1)]
    [InlineData(429, KeyshiftErrorCode.ProviderUnavailable, true, 3)]
    [InlineData(500, KeyshiftErrorCode.ProviderUnavailable, true, 1)]
    [InlineData(502, KeyshiftErrorCode.ProviderUnavailable, true, 3)]
    [InlineData(503, KeyshiftErrorCode.ProviderUnavailable, true, 3)]
    [InlineData(504, KeyshiftErrorCode.ProviderUnavailable, true, 3)]
    public async Task Should_Classify_Status_And_Limit_Retries_When_Server_Refuses(
        int status, KeyshiftErrorCode code, bool isTransient, int requests)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context =>
        {
            context.Response.StatusCode = status;
            context.Response.Headers.Location = "/v1/redirected";
            return Task.FromResult(true);
        };

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        Assert.Equal((code, isTransient), (error.Code, error.IsTransient));
        Assert.Equal(requests, fixture.Server.Requests.Count);
        Assert.DoesNotContain(fixture.Server.Requests, static x => x.Path.Contains("redirected", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Should_Succeed_When_Server_Recovers_Before_Retries_Are_Exhausted()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context =>
        {
            var isFailing = fixture.Server.Requests.Count < 3;
            context.Response.StatusCode = isFailing ? 503 : 200;
            return Task.FromResult(isFailing);
        };

        Assert.NotEmpty(await WrapAsync(fixture));

        Assert.Equal(3, fixture.Server.Requests.Count);
    }

    [Theory]
    [InlineData(503, "token-1", "backoff")]
    [InlineData(403, "token-2", "token_refresh")]
    [InlineData(403, "token-1", null)]
    public async Task Should_Count_Retry_With_Its_Reason_When_First_Request_Fails(int status, string nextToken, string? reason)
    {
        using var retries = new VaultMetrics("keyshift.vault.retries");
        await using var fixture = await TransitFixture.StartAsync(
            Ct, x => x.MaxRetries = status == 503 ? 1 : 0, retries.Register);
        fixture.Server.Override = async context =>
        {
            if (fixture.Server.Requests.Count > 1)
            {
                return false;
            }

            await File.WriteAllTextAsync(fixture.TokenFile, nextToken, Ct);
            context.Response.StatusCode = status;
            return true;
        };

        var error = await Record.ExceptionAsync(() => WrapAsync(fixture));

        Assert.Equal(reason is null, error is KeyProviderException { Code: KeyshiftErrorCode.KeyUnavailable });
        Assert.Equal(reason is null ? 1 : 2, fixture.Server.Requests.Count);
        Assert.Equal(reason is null ? [] : [$"operation=encrypt provider.id=vault-a reason={reason}"], retries.Measurements);
    }

    [Fact]
    public async Task Should_Not_Wait_When_Retry_After_Exceeds_Deadline()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = static context =>
        {
            context.Response.StatusCode = 429;
            context.Response.Headers.RetryAfter = "60";
            return Task.FromResult(true);
        };

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        Assert.Equal(KeyshiftErrorCode.ProviderUnavailable, error.Code);
        Assert.Single(fixture.Server.Requests);
    }

    [Fact]
    public async Task Should_Report_Timeout_When_Server_Hangs()
    {
        await using var fixture = await TransitFixture.StartAsync(
            Ct, static x => x.OperationTimeout = TimeSpan.FromMilliseconds(200));
        fixture.Server.Override = HangAsync;

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        Assert.Equal((KeyshiftErrorCode.ProviderTimeout, true), (error.Code, error.IsTransient));
        Assert.Single(fixture.Server.Requests);
    }

    [Fact]
    public async Task Should_Propagate_Cancellation_When_Caller_Cancels()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var source = CancellationTokenSource.CreateLinkedTokenSource(Ct);
        fixture.Server.Override = async context =>
        {
            await source.CancelAsync();
            return await HangAsync(context);
        };

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => WrapAsync(fixture, source.Token));

        Assert.Single(fixture.Server.Requests);
    }

    [Fact]
    public async Task Should_Report_Unavailable_When_Connection_Is_Refused()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x => x.Address = new Uri("http://127.0.0.1:1"));

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        // Windows retries SYN for several seconds, and the operation deadline fires before the connection is refused.
        Assert.True(error.IsTransient);
        Assert.Contains(error.Code, new[] { KeyshiftErrorCode.ProviderUnavailable, KeyshiftErrorCode.ProviderTimeout });
    }

    [Theory]
    [InlineData("не base64: !!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!!")]
    [InlineData("")]
    [InlineData("****************************************AAA=")]
    public async Task Should_Reject_When_Plaintext_Is_Not_Base64(string plaintext) =>
        await AssertUnwrapRejectedAsync(context => FakeTransitServer.RespondAsync(context, "plaintext", plaintext));

    [Fact]
    public async Task Should_Reject_When_Plaintext_Is_Not_Canonical_Base64() =>
        await AssertUnwrapRejectedAsync(context => FakeTransitServer.RespondAsync(
            context, "plaintext", "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9="));

    [Theory]
    [InlineData(0)]
    [InlineData(16)]
    [InlineData(31)]
    [InlineData(33)]
    [InlineData(64)]
    public async Task Should_Reject_When_Data_Key_Length_Is_Wrong(int length) =>
        await AssertUnwrapRejectedAsync(
            context => FakeTransitServer.RespondAsync(context, "plaintext", Convert.ToBase64String(new byte[length])));

    [Theory]
    [InlineData("")]
    [InlineData("{")]
    [InlineData("[]")]
    [InlineData("null")]
    [InlineData("{\"plaintext\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}")]
    [InlineData("{\"data\":null}")]
    [InlineData("{\"data\":{\"plaintext\":42}}")]
    [InlineData("{\"data\":{\"nested\":{\"plaintext\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\"}}}")]
    public async Task Should_Reject_When_Response_Structure_Is_Unexpected(string body) =>
        await AssertUnwrapRejectedAsync(async context =>
        {
            await context.Response.WriteAsync(body);
            return true;
        });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Should_Reject_When_Response_Is_Too_Large(bool isLengthDeclared) =>
        await AssertUnwrapRejectedAsync(async context =>
        {
            var body = new byte[(64 * 1024) + 1];
            context.Response.ContentLength = isLengthDeclared ? body.Length : null;
            await context.Response.Body.WriteAsync(body);
            return true;
        });

    [Theory]
    [InlineData("vault:v1:\n")]
    [InlineData("vault:vx:AAAA")]
    [InlineData("vault:v1:")]
    [InlineData("other")]
    public async Task Should_Reject_When_Returned_Ciphertext_Is_Malformed(string ciphertext)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = context => FakeTransitServer.RespondAsync(context, "ciphertext", ciphertext);

        var error = await Assert.ThrowsAsync<KeyProviderException>(() => WrapAsync(fixture));

        Assert.Equal(KeyshiftErrorCode.ProviderRejected, error.Code);
    }

    [Fact]
    public async Task Should_Accept_Escaped_Base64_When_Server_Escapes_Slashes()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        var expected = Enumerable.Repeat((byte)0xFF, 32).ToArray();
        fixture.Server.Override = async context =>
        {
            var text = Convert.ToBase64String(expected).Replace("/", "\\/", StringComparison.Ordinal);
            await context.Response.WriteAsync($$$"""{"auth":{"data":{"plaintext":"x"}},"data":{"key_version":1,"plaintext":"{{{text}}}"}}""");
            return true;
        };
        using var key = SecretKey.CreateEmpty();

        await fixture.Provider.UnwrapAsync("vault:v1:AAAA"u8.ToArray(), key, TransitFixture.Context(), Ct);

        Assert.Equal(expected, key.DangerousGetBuffer().ToArray());
    }

    [Fact]
    public async Task Should_Reject_Immediately_When_Queue_Is_Full()
    {
        using var overloads = new VaultMetrics("keyshift.vault.overloads");
        await using var fixture = await TransitFixture.StartAsync(
            Ct, static x => (x.MaxConcurrency, x.MaxQueueLength) = (1, 1), overloads.Register);
        var release = new TaskCompletionSource();
        var entered = new TaskCompletionSource();
        fixture.Server.Override = async _ =>
        {
            entered.TrySetResult();
            await release.Task;
            return false;
        };

        var running = WrapAsync(fixture);
        await entered.Task.WaitAsync(TimeSpan.FromSeconds(30), Ct);
        var queued = WrapAsync(fixture);
        var error = await Assert.ThrowsAsync<KeyshiftOverloadedException>(() => WrapAsync(fixture));
        release.SetResult();
        await Task.WhenAll(running, queued);

        Assert.True(error.IsTransient);
        Assert.Equal(["provider.id=vault-a"], overloads.Measurements);
        Assert.Equal(2, fixture.Server.Requests.Count);
        Assert.NotEmpty(await WrapAsync(fixture));
    }

    private static async Task AssertUnwrapRejectedAsync(Func<HttpContext, Task<bool>> respond)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = respond;
        using var key = SecretKey.CreateEmpty();

        var error = await Assert.ThrowsAsync<KeyProviderException>(
            () => fixture.Provider.UnwrapAsync("vault:v1:AAAA"u8.ToArray(), key, TransitFixture.Context(), Ct));

        Assert.Equal((KeyshiftErrorCode.ProviderRejected, false), (error.Code, error.IsTransient));
        Assert.False(key.HasValue);
        Assert.Single(fixture.Server.Requests);
    }

    private static async Task<byte[]> WrapAsync(TransitFixture fixture, CancellationToken? cancellationToken = null)
    {
        using var key = SecretKey.Generate();
        return await fixture.Provider.WrapAsync(key, TransitFixture.Context(), cancellationToken ?? Ct);
    }

    private static async Task<bool> HangAsync(HttpContext context)
    {
        try
        {
            await Task.Delay(Timeout.Infinite, context.RequestAborted);
        }
        catch (OperationCanceledException)
        {
            // The client closed the connection, as expected.
        }

        return true;
    }
}
