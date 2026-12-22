namespace Levante.Keyshift.Samples.AppHost;

/// <summary>Vault Agent or OpenBao Agent: logs in via AppRole and writes the token to a file, as in a production deployment.</summary>
internal sealed class TransitAgentResource(string name, TransitServerResource server, string sinkDirectory)
    : ContainerResource(name)
{
    public TransitServerResource Server => server;

    /// <summary>Directory on the host where the Agent writes the token.</summary>
    public string SinkDirectory => sinkDirectory;

    /// <summary>Token file read by the SDK.</summary>
    public string TokenFile => Path.Combine(sinkDirectory, "app.token");
}
