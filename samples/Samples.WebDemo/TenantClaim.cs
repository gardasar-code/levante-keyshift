using System.Security.Claims;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>
/// The only source of the tenant. The claim is set by the authentication scheme, so nothing in the route, the query, the headers
/// or the body of a request selects a tenant.
/// </summary>
internal static class TenantClaim
{
    public const string Name = "tenant_id";

    public static Guid? Find(ClaimsPrincipal user) =>
        Guid.TryParse(user.FindFirstValue(Name), out var id) && id != Guid.Empty ? id : null;

    /// <summary>Tenant of an authorized request: the authorization policy has already checked the claim.</summary>
    public static Guid GetTenantId(this ClaimsPrincipal user) =>
        Find(user) ?? throw new InvalidOperationException("The request was not authorized: it has no tenant.");
}
