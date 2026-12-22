namespace Levante.Keyshift.Samples.AppHost;

/// <summary>
/// Vault или OpenBao в режиме разработки: хранение в памяти, TLS от CA стенда. Только для стенда.
/// HTTP-адрес оставлен для подготовки стенда и проверки готовности, приложения подключаются по HTTPS.
/// </summary>
internal sealed class TransitServerResource(string name, ParameterResource rootToken, string tokenDirectory)
    : ContainerResource(name)
{
    /// <summary>HTTP без TLS: только для подготовки стенда.</summary>
    public const string EndpointName = "http";

    /// <summary>HTTPS с действующим сертификатом от CA стенда.</summary>
    public const string HttpsEndpointName = "https";

    /// <summary>HTTPS с истёкшим сертификатом.</summary>
    public const string ExpiredEndpointName = "https-expired";

    /// <summary>HTTPS с сертификатом на чужое имя.</summary>
    public const string OtherNameEndpointName = "https-other-name";

    /// <summary>Порт HTTPS внутри сети контейнеров. Порты кластера заняты следующими номерами, поэтому шаг 10.</summary>
    public const int HttpsPort = 8300;

    public const int ExpiredPort = 8310;

    public const int OtherNamePort = 8320;

    /// <summary>Ключ, которым пользуется приложение.</summary>
    public const string KeyName = "profile";

    /// <summary>Политика приложения: только <c>encrypt</c> и <c>decrypt</c> на <see cref="KeyName"/>.</summary>
    public const string AppPolicy = "keyshift-app";

    /// <summary>Роль AppRole, под которой входит Vault Agent.</summary>
    public const string AgentRole = "keyshift-agent";

    /// <summary>
    /// Срок жизни токена Agent. Короткий, чтобы тесты видели замену токена за секунды. Продление дальше него
    /// невозможно, поэтому Agent каждый раз входит заново и пишет новый токен.
    /// </summary>
    public static readonly TimeSpan AgentTokenTtl = TimeSpan.FromSeconds(15);

    public ParameterResource RootToken => rootToken;

    public EndpointReference Endpoint => field ??= new EndpointReference(this, EndpointName);

    public EndpointReference HttpsEndpoint => field ??= new EndpointReference(this, HttpsEndpointName);

    /// <summary>Токен приложения с политикой <see cref="AppPolicy"/>.</summary>
    public string AppTokenFile => Path.Combine(tokenDirectory, Name, "app.token");

    /// <summary>Учётные данные AppRole для Agent. Появляются после подготовки сервера.</summary>
    public (string RoleId, string SecretId)? AgentCredentials { get; set; }
}
