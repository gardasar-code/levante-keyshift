using System.Net.Http.Headers;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Authentication;
using Microsoft.Extensions.Options;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>
/// DEVELOPMENT ONLY. Accepts random tokens that the stand creates for each run and maps each of them to one tenant. The client
/// proves the tenant with a secret and cannot choose another one. There is no expiry, revocation or user here.
/// </summary>
internal sealed class DevelopmentTokenHandler(
    IOptionsMonitor<DevelopmentTokenOptions> options, ILoggerFactory logger, UrlEncoder encoder)
    : AuthenticationHandler<DevelopmentTokenOptions>(options, logger, encoder)
{
    public const string SchemeName = "DevelopmentToken";

    protected override Task<AuthenticateResult> HandleAuthenticateAsync()
    {
        if (!AuthenticationHeaderValue.TryParse(Request.Headers.Authorization, out var header)
            || !string.Equals(header.Scheme, "Bearer", StringComparison.OrdinalIgnoreCase)
            || header.Parameter is null)
        {
            return Task.FromResult(AuthenticateResult.NoResult());
        }

        if (!Options.Tenants.TryGetValue(DevelopmentTokenOptions.Hash(header.Parameter), out var tenantId))
        {
            return Task.FromResult(AuthenticateResult.Fail("Unknown development token."));
        }

        var identity = new ClaimsIdentity([new Claim(TenantClaim.Name, tenantId.ToString())], SchemeName);
        return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), SchemeName)));
    }
}

internal sealed class DevelopmentTokenOptions : AuthenticationSchemeOptions
{
    /// <summary>Tenants by the hash of their token, so that the time of a lookup says nothing about the tokens.</summary>
    public Dictionary<string, Guid> Tenants { get; } = [];

    public static string Hash(string token) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    /// <summary>Reads pairs of <c>TenantId</c> and <c>TokenFile</c>. The tokens themselves are not in the configuration.</summary>
    public void Load(IConfiguration section)
    {
        foreach (var item in section.GetChildren())
        {
            Tenants.Add(Hash(File.ReadAllText(item.GetValue<string>("TokenFile")!)), item.GetValue<Guid>("TenantId"));
        }
    }
}
