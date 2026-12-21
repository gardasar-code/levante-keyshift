namespace Levante.Keyshift.Samples.AppHost;

/// <summary>Vault или OpenBao в режиме разработки: память вместо диска, HTTP вместо TLS. Только для стенда.</summary>
internal sealed class TransitServerResource(string name, ParameterResource rootToken, string tokenDirectory)
    : ContainerResource(name)
{
    public const string EndpointName = "http";

    /// <summary>Ключ, которым пользуется приложение.</summary>
    public const string KeyName = "profile";

    public ParameterResource RootToken => rootToken;

    public EndpointReference Endpoint => field ??= new EndpointReference(this, EndpointName);

    /// <summary>Токен приложения: только <c>encrypt</c> и <c>decrypt</c> на <see cref="KeyName"/>.</summary>
    public string AppTokenFile => Path.Combine(tokenDirectory, Name, "app.token");
}
