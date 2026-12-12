using System.Security.Claims;
using CodeReviewer.Api.Data;
using CodeReviewer.Api.Models;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);

var connectionString = builder.Configuration.GetConnectionString("Database")
    ?? throw new InvalidOperationException("ConnectionStrings:Database must be configured.");

builder.Services.AddDbContext<AppDbContext>(options => options.UseNpgsql(connectionString));
builder.Services.AddIdentityApiEndpoints<AppUser>(options =>
{
    options.User.RequireUniqueEmail = true;
    options.Password.RequiredLength = 12;
    options.Password.RequireDigit = true;
    options.Password.RequireLowercase = true;
    options.Password.RequireUppercase = true;
    options.Password.RequireNonAlphanumeric = true;
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
}).AddEntityFrameworkStores<AppDbContext>();

builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.Services.AddHealthChecks();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddFixedWindowLimiter("api", limiter =>
    {
        limiter.PermitLimit = 60;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.QueueLimit = 0;
        limiter.AutoReplenishment = true;
    });
});
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
    // Set KnownProxies/KnownNetworks for the actual production ingress.
});

var app = builder.Build();
app.UseForwardedHeaders();
app.UseExceptionHandler();
app.UseHttpsRedirection();
app.Use(async (context, next) =>
{
    context.Response.Headers.TryAdd("X-Content-Type-Options", "nosniff");
    context.Response.Headers.TryAdd("X-Frame-Options", "DENY");
    context.Response.Headers.TryAdd("Referrer-Policy", "no-referrer");
    context.Response.Headers.TryAdd("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
    await next();
});
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();

app.MapHealthChecks("/health/live");
app.MapHealthChecks("/health/ready");
app.MapGet("/api/v1", () => Results.Ok(new
{
    service = "AI Security Code Reviewer API",
    version = "v1",
    status = "identity-and-project-persistence"
})).RequireRateLimiting("api");

app.MapGroup("/api/v1/auth")
    .MapIdentityApi<AppUser>()
    .RequireRateLimiting("api");

var projects = app.MapGroup("/api/v1/projects")
    .RequireAuthorization()
    .RequireRateLimiting("api");

projects.MapGet("/", async (ClaimsPrincipal principal, AppDbContext db, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();

    var items = await db.Projects.AsNoTracking()
        .Where(project => project.OwnerId == ownerId)
        .OrderByDescending(project => project.CreatedAtUtc)
        .Select(project => new ProjectResponse(project.Id, project.Name, project.CreatedAtUtc))
        .ToListAsync(cancellationToken);

    return Results.Ok(items);
});

projects.MapPost("/", async (CreateProjectRequest request, ClaimsPrincipal principal, AppDbContext db, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();
    if (string.IsNullOrWhiteSpace(request.Name) || request.Name.Trim().Length > 100)
        return Results.ValidationProblem(new Dictionary<string, string[]>
        {
            ["name"] = ["Project name must contain 1–100 characters."]
        });

    var project = new Project
    {
        Id = Guid.NewGuid(),
        OwnerId = ownerId,
        Name = request.Name.Trim(),
        CreatedAtUtc = DateTimeOffset.UtcNow
    };

    db.Projects.Add(project);
    await db.SaveChangesAsync(cancellationToken);

    return Results.Created($"/api/v1/projects/{project.Id}",
        new ProjectResponse(project.Id, project.Name, project.CreatedAtUtc));
});

projects.MapGet("/{id:guid}", async (Guid id, ClaimsPrincipal principal, AppDbContext db, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();

    var project = await db.Projects.AsNoTracking()
        .Where(item => item.Id == id && item.OwnerId == ownerId)
        .Select(item => new ProjectResponse(item.Id, item.Name, item.CreatedAtUtc))
        .SingleOrDefaultAsync(cancellationToken);

    return project is null ? Results.NotFound() : Results.Ok(project);
});

app.Run();

static string? GetUserId(ClaimsPrincipal principal) =>
    principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue("sub");

public sealed record CreateProjectRequest(string Name);
public sealed record ProjectResponse(Guid Id, string Name, DateTimeOffset CreatedAtUtc);

public partial class Program { }
