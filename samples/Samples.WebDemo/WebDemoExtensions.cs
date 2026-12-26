using Levante.Keyshift.Vault;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Diagnostics.HealthChecks;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Npgsql;

namespace Levante.Keyshift.Samples.WebDemo;

/// <summary>Composition of the application. The tests build the same application with their own configuration.</summary>
internal static class WebDemoExtensions
{
    private const int MaxRequestBodySize = 16 * 1024;

    public static void AddWebDemo(this WebApplicationBuilder builder)
    {
        builder.WebHost.ConfigureKestrel(static x => x.Limits.MaxRequestBodySize = MaxRequestBodySize);

        builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
        foreach (var provider in builder.Configuration.GetSection("Providers").GetChildren())
        {
            builder.Services.AddKeyshiftVaultTransit(provider.Key, provider);
        }

        var connectionString = builder.Configuration.GetConnectionString("profiles")
            ?? throw new InvalidOperationException("The connection string 'profiles' is not set.");
        // The connection with the lock of the migration job is idle during a pass. Without this a firewall may drop it.
        connectionString = new NpgsqlConnectionStringBuilder(connectionString) { KeepAlive = 30 }.ConnectionString;
        builder.Services.AddSingleton(_ => NpgsqlDataSource.Create(connectionString));
        builder.Services.AddSingleton<ProfileRepository>();
        builder.Services.AddSingleton<ProfileService>();
        builder.Services.TryAddSingleton(TimeProvider.System);

        builder.AddTenantAuthentication();
        builder.Services.AddProblemDetails();
        builder.Services.AddExceptionHandler<KeyshiftExceptionHandler>();
        // In Development a malformed body would otherwise be an exception, and the handler would turn it into 500.
        builder.Services.Configure<RouteHandlerOptions>(static x => x.ThrowOnBadRequest = false);
        builder.AddMigrationJob();
        builder.AddKmsHealthCheck();
    }

    public static void UseWebDemo(this WebApplication app)
    {
        app.UseExceptionHandler();
        // An empty 401, 403 or 404 gets a problem details body, the same for every reason.
        app.UseStatusCodePages();
        app.UseAuthentication();
        app.UseAuthorization();
        app.MapProfiles();

        // Liveness runs no checks: a restart does not repair the KMS.
        app.MapHealthChecks("/health/live", new HealthCheckOptions { Predicate = static _ => false }).AllowAnonymous();
        // The default response is one word, Healthy or Unhealthy. Do not add descriptions or exceptions to it.
        app.MapHealthChecks("/health/ready", new HealthCheckOptions { Predicate = static x => x.Tags.Contains("ready") })
            .AllowAnonymous();
    }

    private static void AddTenantAuthentication(this WebApplicationBuilder builder)
    {
        // FOR PRODUCTION: replace this block with the scheme of your identity provider, for example AddJwtBearer.
        // The rest of the application needs only the claim TenantClaim.Name, issued by a party that the client cannot influence.
        if (!builder.Environment.IsDevelopment())
        {
            throw new InvalidOperationException(
                "The sample has only development tokens. Configure the authentication of your identity provider first.");
        }

        builder.Services
            .AddAuthentication(DevelopmentTokenHandler.SchemeName)
            .AddScheme<DevelopmentTokenOptions, DevelopmentTokenHandler>(
                DevelopmentTokenHandler.SchemeName,
                options => options.Load(builder.Configuration.GetSection("DevelopmentTokens")));

        // The fallback policy covers every endpoint that does not say otherwise, so a new one is not public by accident.
        builder.Services.AddAuthorizationBuilder().SetFallbackPolicy(new AuthorizationPolicyBuilder()
            .RequireAuthenticatedUser()
            .RequireAssertion(static x => TenantClaim.Find(x.User) is not null)
            .Build());
    }

    private static void AddMigrationJob(this WebApplicationBuilder builder)
    {
        builder.Services.AddOptions<MigrationJobOptions>()
            .BindConfiguration("Migration")
            .Validate(
                static x => x.BatchSize is > 0 and <= EnvelopeBatch.MaxCount
                    && x.IdleDelay > TimeSpan.Zero && x.RetryDelay > TimeSpan.Zero,
                "Migration: BatchSize must be 1 to 128, IdleDelay and RetryDelay must be positive.")
            .ValidateOnStart();
        builder.Services.AddSingleton<ProfileMigrationJob>();
        builder.Services.AddHostedService(static x => x.GetRequiredService<ProfileMigrationJob>());
    }

    private static void AddKmsHealthCheck(this WebApplicationBuilder builder)
    {
        builder.Services.AddOptions<KmsHealthOptions>()
            .BindConfiguration("KmsHealth")
            .Validate(
                static x => x.Purposes.Count > 0 && x.CacheDuration >= TimeSpan.Zero
                    && x.FailureCacheDuration >= TimeSpan.Zero && x.OverloadTolerance > x.CacheDuration
                    && x.Timeout > TimeSpan.Zero,
                "KmsHealth: Purposes must not be empty, the cache durations must not be negative, OverloadTolerance must be longer "
                    + "than CacheDuration, Timeout must be positive.")
            .ValidateOnStart();

        // A singleton: the cached result must survive from one probe to the next.
        builder.Services.AddSingleton<KmsHealthCheck>();
        builder.Services.AddHealthChecks().AddCheck<KmsHealthCheck>("kms", tags: ["ready"]);
    }
}
