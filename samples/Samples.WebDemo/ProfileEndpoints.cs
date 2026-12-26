using System.Security.Claims;
using Microsoft.AspNetCore.Http.HttpResults;

namespace Levante.Keyshift.Samples.WebDemo;

internal static class ProfileEndpoints
{
    private const int MaxEmailLength = 254;

    public static void MapProfiles(this IEndpointRouteBuilder app)
    {
        var profiles = app.MapGroup("/profiles");
        // The responses have personal data in plaintext.
        profiles.AddEndpointFilter(static (context, next) =>
        {
            context.HttpContext.Response.Headers.CacheControl = "no-store";
            return next(context);
        });
        profiles.MapPost("/", CreateAsync);
        profiles.MapGet("/{id:guid}", ReadAsync);
        profiles.MapPut("/{id:guid}", UpdateAsync);
    }

    private static async Task<Results<Created<ProfileResponse>, ValidationProblem>> CreateAsync(
        EmailRequest request, ClaimsPrincipal user, ProfileService profiles, CancellationToken cancellationToken)
    {
        if (!IsValid(request.Email))
        {
            return InvalidEmail();
        }

        var id = await profiles.CreateAsync(user.GetTenantId(), request.Email, cancellationToken);
        return TypedResults.Created($"/profiles/{id}", new ProfileResponse(id, request.Email));
    }

    /// <summary>A profile of another tenant and a profile that does not exist give the same 404.</summary>
    private static async Task<Results<Ok<ProfileResponse>, NotFound>> ReadAsync(
        Guid id, ClaimsPrincipal user, ProfileService profiles, CancellationToken cancellationToken) =>
        await profiles.ReadAsync(user.GetTenantId(), id, cancellationToken) is { } email
            ? TypedResults.Ok(new ProfileResponse(id, email))
            : TypedResults.NotFound();

    private static async Task<Results<NoContent, NotFound, ValidationProblem>> UpdateAsync(
        Guid id, EmailRequest request, ClaimsPrincipal user, ProfileService profiles, CancellationToken cancellationToken)
    {
        if (!IsValid(request.Email))
        {
            return InvalidEmail();
        }

        return await profiles.UpdateAsync(user.GetTenantId(), id, request.Email, cancellationToken)
            ? TypedResults.NoContent()
            : TypedResults.NotFound();
    }

    private static bool IsValid([System.Diagnostics.CodeAnalysis.NotNullWhen(true)] string? email) =>
        email is { Length: > 2 and <= MaxEmailLength } && email.IndexOf('@', 1) is > 0 and var at && at < email.Length - 1;

    private static ValidationProblem InvalidEmail() => TypedResults.ValidationProblem(
        new Dictionary<string, string[]> { ["email"] = ["An email address of up to 254 characters is required."] });
}

internal sealed record EmailRequest(string? Email);

internal sealed record ProfileResponse(Guid Id, string Email);
