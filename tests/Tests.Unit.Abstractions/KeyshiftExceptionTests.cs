using System.Security.Cryptography;

namespace Levante.Keyshift.Tests.Unit.Abstractions;

public sealed class KeyshiftExceptionTests
{
    public static TheoryData<KeyshiftException, KeyshiftErrorCode, string, bool> Exceptions => new()
    {
        { new EnvelopeFormatException(KeyshiftErrorCode.InvalidEnvelope, "m"), KeyshiftErrorCode.InvalidEnvelope, "LKS1001: m", false },
        { new EnvelopeAuthenticationException("m"), KeyshiftErrorCode.AuthenticationFailed, "LKS1003: m", false },
        { new KeyshiftPolicyException("m"), KeyshiftErrorCode.PolicyViolation, "LKS2001: m", false },
        { new KeyProviderException(KeyshiftErrorCode.ProviderTimeout, "m", true), KeyshiftErrorCode.ProviderTimeout, "LKS3003: m", true },
        { new KeyshiftOverloadedException("m"), KeyshiftErrorCode.Overloaded, "LKS4001: m", true },
    };

    [Theory]
    [MemberData(nameof(Exceptions), DisableDiscoveryEnumeration = true)]
    public void Should_Expose_Code_And_Transience_When_Created(
        KeyshiftException exception, KeyshiftErrorCode code, string message, bool isTransient)
    {
        Assert.IsType<CryptographicException>(exception, exactMatch: false);
        Assert.Equal((code, message, isTransient), (exception.Code, exception.Message, exception.IsTransient));
    }

    [Fact]
    public async Task Should_Report_Unsupported_Rewrap_When_Provider_Does_Not_Override_It()
    {
        IKeyWrappingProvider provider = new MinimalProvider();

        await Assert.ThrowsAsync<NotSupportedException>(
            () => provider.RewrapAsync(default, new WrapContext("k"), TestContext.Current.CancellationToken));
    }

    private sealed class MinimalProvider : IKeyWrappingProvider
    {
        public string ProviderId => "minimal";

        public ProviderCapabilities Capabilities => ProviderCapabilities.None;

        public Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken) =>
            throw new NotImplementedException();

        public Task UnwrapAsync(
            ReadOnlyMemory<byte> wrappedKey, SecretKey destination, WrapContext context, CancellationToken cancellationToken) =>
            throw new NotImplementedException();
    }
}
