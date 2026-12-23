using System.Diagnostics;
using System.Text;
using Levante.Keyshift.Diagnostics;
using Levante.Keyshift.Tests.Shared.Vault;
using Levante.Keyshift.Vault;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.DependencyInjection;

namespace Levante.Keyshift.Tests.Unit.Vault;

/// <summary>The identifier of a KMS response in the SDK span.</summary>
public sealed class RequestIdTests : IDisposable
{
    private const string RequestId = "3f0c2a5e-9b1d-4c7e-8a64-0d5b7e21c9af";
    private const string ApplicationName = "Application";

    private static readonly ActivitySource Sdk = new(KeyshiftDiagnostics.ActivitySourceName);
    private static readonly ActivitySource Application = new(ApplicationName);

    private readonly ActivityListener _listener = new()
    {
        ShouldListenTo = static x => x.Name is KeyshiftDiagnostics.ActivitySourceName or ApplicationName,
        Sample = static (ref _) => ActivitySamplingResult.AllDataAndRecorded,
    };

    public RequestIdTests() => ActivitySource.AddActivityListener(_listener);

    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    public void Dispose() => _listener.Dispose();

    [Fact]
    public void Should_Match_Core_Source_Name_When_Adapter_Has_Its_Own_Constant() =>
        Assert.Equal(KeyshiftDiagnostics.ActivitySourceName, VaultTelemetry.SdkSourceName);

    [Fact]
    public async Task Should_Add_Event_For_Each_Response_When_Operation_Makes_Several_Requests()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct, static x =>
        {
            x.EnableRewrap = true;
            x.Keys[0].ContextBinding = true;
        });
        using var key = SecretKey.Generate();
        var wrapped = await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);
        using var span = Sdk.StartActivity("keyshift.migrate")!;

        await fixture.Provider.RewrapAsync(wrapped, TransitFixture.Context(), Ct);

        Assert.Equal(["decrypt", "encrypt"], span.Events.Select(static x => GetTag(x, "keyshift.vault.operation")));
        Assert.All(span.Events, static x =>
        {
            Assert.Equal("keyshift.vault.response", x.Name);
            Assert.Equal(FakeTransitServer.RequestId, GetTag(x, "keyshift.vault.request_id"));
            Assert.Equal(2, x.Tags.Count());
        });
    }

    [Fact]
    public async Task Should_Add_Event_Only_To_Sdk_Span_When_Application_Has_Its_Own()
    {
        Activity? sdk = null;
        using var span = Application.StartActivity("request")!;
        _listener.ActivityStopped = x => sdk = x.TraceId == span.TraceId ? x : sdk;
        await using var fixture = await TransitFixture.StartAsync(Ct, configureServices: static services =>
            services.AddKeyshift(static options => options.Policies.Add(new PolicyOptions
            {
                Purpose = "profile.email",
                Write = new RouteOptions { ProviderId = "vault-a", KeyId = TransitFixture.KeyId },
            })));

        await fixture.Services.GetRequiredService<IEnvelopeEncryptor>().EncryptAsync(
            new byte[] { 1 }, EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1"), Ct);

        Assert.Equal("keyshift.encrypt", sdk?.OperationName);
        Assert.Equal(FakeTransitServer.RequestId, GetTag(Assert.Single(sdk!.Events), "keyshift.vault.request_id"));
        Assert.Empty(span.Events);
        Assert.Empty(span.TagObjects);
    }

    [Fact]
    public async Task Should_Not_Touch_Application_Span_When_Sdk_Has_No_Span()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        using var key = SecretKey.Generate();
        using var span = Application.StartActivity("request")!;

        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);

        Assert.Empty(span.Events);
        Assert.Empty(span.TagObjects);
    }

    [Fact]
    public async Task Should_Add_Event_Only_For_Successful_Response_When_Request_Is_Repeated()
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        var attempts = 0;
        fixture.Server.Override = async context =>
        {
            if (attempts++ > 0)
            {
                return false;
            }

            context.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await context.Response.WriteAsync($$"""{"request_id":"{{RequestId}}","errors":[]}""");
            return true;
        };
        using var key = SecretKey.Generate();
        using var span = Sdk.StartActivity("keyshift.encrypt")!;

        await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);

        Assert.Equal(2, attempts);
        Assert.Equal(FakeTransitServer.RequestId, GetTag(Assert.Single(span.Events), "keyshift.vault.request_id"));
    }

    [Theory]
    [InlineData("null")]
    [InlineData("1")]
    [InlineData("{\"request_id\":\"" + RequestId + "\"}")]
    [InlineData("\"\"")]
    [InlineData("\"" + RequestId + "0\"")]
    [InlineData("\"3f0c2a5e-9b1d-4c7e-8a64-0d5b7e21c9a\"")]
    [InlineData("\"3f0c2a5e-9b1d-4c7e-8a64-0d5b7e21c9ag\"")]
    [InlineData("\"3f0c2a5e-9b1d-4c7e-8a64-0d5b7e21c9\\n\"")]
    [InlineData("\"3f0c2a5e-9b1d-4c7e-8a64-0d5b7e21c9\u0430\"")]
    public async Task Should_Drop_Identifier_When_Value_Is_Invalid(string value)
    {
        await using var fixture = await TransitFixture.StartAsync(Ct);
        fixture.Server.Override = async context =>
        {
            // The identifier inside "data" is not the one of the response.
            await context.Response.WriteAsync(
                $$$"""{"request_id":{{{value}}},"data":{"request_id":"{{{RequestId}}}","ciphertext":"vault:v1:AAAA"}}""");
            return true;
        };
        using var key = SecretKey.Generate();
        using var span = Sdk.StartActivity("keyshift.encrypt")!;

        var wrapped = await fixture.Provider.WrapAsync(key, TransitFixture.Context(), Ct);

        Assert.Equal("vault:v1:AAAA", Encoding.ASCII.GetString(wrapped));
        Assert.Empty(span.Events);
    }

    [Fact]
    public void Should_Not_Allocate_When_Span_Is_Absent_Or_Not_Recorded()
    {
        var body = Encoding.ASCII.GetBytes($$"""{"request_id":"{{RequestId}}"}""");
        Assert.Null(Activity.Current);
        Assert.Equal(0, Measure(body));

        using var span = Sdk.StartActivity("keyshift.encrypt")!;
        Assert.NotEqual(0, Measure(body));

        span.IsAllDataRequested = false;
        Assert.Equal(0, Measure(body));
    }

    private static long Measure(byte[] body)
    {
        // The first call may allocate for the runtime itself.
        VaultTelemetry.RecordResponse("encrypt", body);
        var before = GC.GetAllocatedBytesForCurrentThread();
        VaultTelemetry.RecordResponse("encrypt", body);
        return GC.GetAllocatedBytesForCurrentThread() - before;
    }

    private static object? GetTag(ActivityEvent item, string name) => item.Tags.Single(x => x.Key == name).Value;
}
