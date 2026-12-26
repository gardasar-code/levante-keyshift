using Levante.Keyshift.Samples.WebDemo;

var builder = WebApplication.CreateBuilder(args);
builder.AddWebDemo();

var app = builder.Build();
app.UseWebDemo();

// A real application creates its tables with a migration tool, not at startup.
await app.Services.GetRequiredService<ProfileRepository>().CreateTableAsync(app.Lifetime.ApplicationStopping);
await app.RunAsync();
