namespace Levante.Keyshift.Samples.AppHost;

/// <summary>Vault Agent или OpenBao Agent: входит по AppRole и пишет токен в файл, как в рабочем развёртывании.</summary>
internal sealed class TransitAgentResource(string name, TransitServerResource server, string sinkDirectory)
    : ContainerResource(name)
{
    public TransitServerResource Server => server;

    /// <summary>Каталог на хосте, куда Agent пишет токен.</summary>
    public string SinkDirectory => sinkDirectory;

    /// <summary>Файл токена, который читает SDK.</summary>
    public string TokenFile => Path.Combine(sinkDirectory, "app.token");
}
