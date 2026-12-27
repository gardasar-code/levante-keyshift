namespace Levante.Keyshift.Samples.AppHost;

/// <summary>
/// Vault or OpenBao in dev mode: in-memory storage, TLS from the stand CA. Stand only.
/// The HTTP address is kept for stand preparation and readiness checks; applications connect over HTTPS.
/// </summary>
internal sealed class TransitServerResource(string name, ParameterResource rootToken, string tokenDirectory, StandTls tls)
    : ContainerResource(name)
{
    /// <summary>HTTP without TLS: only for stand preparation.</summary>
    public const string EndpointName = "http";

    /// <summary>HTTPS with a valid certificate from the stand CA.</summary>
    public const string HttpsEndpointName = "https";

    /// <summary>HTTPS with an expired certificate.</summary>
    public const string ExpiredEndpointName = "https-expired";

    /// <summary>HTTPS with a certificate for a different name.</summary>
    public const string OtherNameEndpointName = "https-other-name";

    /// <summary>HTTPS with a valid certificate that requires a client certificate from the stand CA.</summary>
    public const string ClientCertificateEndpointName = "https-client-certificate";

    /// <summary>HTTPS port inside the container network. The cluster ports take the next numbers, hence the step of 10.</summary>
    public const int HttpsPort = 8300;

    public const int ExpiredPort = 8310;

    public const int OtherNamePort = 8320;

    public const int ClientCertificatePort = 8330;

    /// <summary>Key used by the application.</summary>
    public const string KeyName = "profile";

    /// <summary>Keys of the search sample: the index in use and the one that replaces it.</summary>
    public static readonly string[] IndexKeyNames = ["profile-email-index", "profile-email-index-v2"];

    /// <summary>
    /// Application policy: only <c>encrypt</c> and <c>decrypt</c> on <see cref="KeyName"/>, only <c>hmac</c> on <see cref="IndexKeyNames"/>.
    /// </summary>
    public const string AppPolicy = "keyshift-app";

    /// <summary>AppRole role the Vault Agent logs in with.</summary>
    public const string AgentRole = "keyshift-agent";

    /// <summary>
    /// Agent token TTL. Short, so that tests see the token replaced within seconds. Renewal beyond it
    /// is impossible, so the Agent logs in again each time and writes a new token.
    /// </summary>
    public static readonly TimeSpan AgentTokenTtl = TimeSpan.FromSeconds(15);

    public ParameterResource RootToken => rootToken;

    /// <summary>CA that issued the server certificates and whose client certificates the server accepts.</summary>
    public StandTls Tls => tls;

    public EndpointReference Endpoint => field ??= new EndpointReference(this, EndpointName);

    public EndpointReference HttpsEndpoint => field ??= new EndpointReference(this, HttpsEndpointName);

    /// <summary>Application token with the policy <see cref="AppPolicy"/>.</summary>
    public string AppTokenFile => Path.Combine(tokenDirectory, Name, "app.token");

    /// <summary>AppRole credentials for the Agent. Appear after the server is prepared.</summary>
    public (string RoleId, string SecretId)? AgentCredentials { get; set; }
}
