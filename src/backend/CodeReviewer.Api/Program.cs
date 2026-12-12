using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text.Json;
using CodeReviewer.Api.Data;
using CodeReviewer.Api.Models;
using Microsoft.AspNetCore.HttpOverrides;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.EntityFrameworkCore;

const int maxUploadBytes = 10 * 1024 * 1024;
const int maxPersistedFindings = 1000;

var builder = WebApplication.CreateBuilder(args);
var connectionString = builder.Configuration.GetConnectionString("Database")
    ?? throw new InvalidOperationException("ConnectionStrings:Database must be configured.");
var analyzerBaseUrl = builder.Configuration["Analyzer:BaseUrl"] ?? "http://analyzer:8000/";
var analyzerToken = builder.Configuration["Analyzer:SharedToken"]
    ?? throw new InvalidOperationException("Analyzer:SharedToken must be configured.");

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

builder.Services.AddHttpClient("analyzer", client =>
{
    client.BaseAddress = new Uri(analyzerBaseUrl, UriKind.Absolute);
    client.Timeout = TimeSpan.FromSeconds(130);
    client.DefaultRequestHeaders.Add("X-Internal-Analyzer-Key", analyzerToken);
});
builder.Services.AddAuthorization();
builder.Services.AddProblemDetails();
builder.Services.AddHealthChecks();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    options.AddFixedWindowLimiter("api", limiter =>
    {
        limiter.PermitLimit = 10;
        limiter.Window = TimeSpan.FromMinutes(1);
        limiter.QueueLimit = 0;
        limiter.AutoReplenishment = true;
    });
});
builder.Services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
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
    status = "authenticated-persistent-scanning"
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

projects.MapPost("/{projectId:guid}/scans", async (
    Guid projectId,
    HttpRequest request,
    ClaimsPrincipal principal,
    AppDbContext db,
    IHttpClientFactory clients,
    CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();

    var ownsProject = await db.Projects.AnyAsync(
        project => project.Id == projectId && project.OwnerId == ownerId,
        cancellationToken);
    if (!ownsProject) return Results.NotFound();

    if (request.ContentType is null ||
        !request.ContentType.Split(';')[0].Trim().Equals("application/zip", StringComparison.OrdinalIgnoreCase))
        return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);
    if (request.ContentLength is > maxUploadBytes)
        return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);

    await using var archive = new MemoryStream();
    var buffer = new byte[64 * 1024];
    var total = 0;
    while (true)
    {
        var read = await request.Body.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken);
        if (read == 0) break;
        total += read;
        if (total > maxUploadBytes)
            return Results.StatusCode(StatusCodes.Status413PayloadTooLarge);
        await archive.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
    }
    if (total == 0) return Results.BadRequest(new { error = "The ZIP upload is empty." });

    var scan = new Scan
    {
        Id = Guid.NewGuid(),
        ProjectId = projectId,
        Status = "running",
        Engine = "semgrep",
        CreatedAtUtc = DateTimeOffset.UtcNow,
        FindingCount = 0
    };
    db.Scans.Add(scan);
    await db.SaveChangesAsync(cancellationToken);

    try
    {
        archive.Position = 0;
        using var multipart = new MultipartFormDataContent();
        using var fileContent = new StreamContent(archive);
        fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
        multipart.Add(fileContent, "file", "source.zip");

        var analyzer = clients.CreateClient("analyzer");
        using var analyzerResponse = await analyzer.PostAsync("api/v1/scans", multipart, cancellationToken);

        if (analyzerResponse.StatusCode == System.Net.HttpStatusCode.BadRequest ||
            analyzerResponse.StatusCode == System.Net.HttpStatusCode.UnsupportedMediaType)
        {
            scan.Status = "failed";
            scan.FailureCode = "invalid_archive";
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(cancellationToken);
            return Results.BadRequest(new { scanId = scan.Id, error = "The uploaded archive was rejected by secure intake validation." });
        }

        if (!analyzerResponse.IsSuccessStatusCode)
        {
            scan.Status = "failed";
            scan.FailureCode = "analyzer_unavailable";
            scan.CompletedAtUtc = DateTimeOffset.UtcNow;
            await db.SaveChangesAsync(cancellationToken);
            return Results.Problem("Static analysis did not complete. No findings were recorded as successful.", statusCode: 502);
        }

        var analyzerResult = await analyzerResponse.Content.ReadFromJsonAsync<AnalyzerScanResponse>(
            new JsonSerializerOptions(JsonSerializerDefaults.Web), cancellationToken);
        if (analyzerResult is null || analyzerResult.Findings is null)
            throw new JsonException("Analyzer response was empty.");

        var findings = analyzerResult.Findings.Take(maxPersistedFindings).Select(item => new Finding
        {
            Id = Guid.NewGuid(),
            ScanId = scan.Id,
            RuleId = Limit(item.RuleId, 200),
            FilePath = Limit(item.Path, 500),
            StartLine = Math.Max(1, item.StartLine),
            EndLine = Math.Max(Math.Max(1, item.StartLine), item.EndLine),
            Severity = Limit(item.Severity.ToUpperInvariant(), 20),
            Message = Limit(item.Message, 2000),
            Source = "semgrep"
        }).ToList();

        db.Findings.AddRange(findings);
        scan.Status = "completed";
        scan.FindingCount = findings.Count;
        scan.CompletedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(cancellationToken);

        return Results.Created(
            $"/api/v1/projects/{projectId}/scans/{scan.Id}",
            new ScanResponse(scan.Id, scan.ProjectId, scan.Status, scan.Engine,
                scan.CreatedAtUtc, scan.CompletedAtUtc, scan.FindingCount));
    }
    catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
    {
        scan.Status = "failed";
        scan.FailureCode = "analyzer_timeout";
        scan.CompletedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(CancellationToken.None);
        return Results.Problem("Static analysis timed out. No findings were recorded as successful.", statusCode: 504);
    }
    catch (HttpRequestException)
    {
        scan.Status = "failed";
        scan.FailureCode = "analyzer_connection_failed";
        scan.CompletedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(CancellationToken.None);
        return Results.Problem("Static analysis service is unavailable.", statusCode: 503);
    }
    catch (JsonException)
    {
        scan.Status = "failed";
        scan.FailureCode = "invalid_analyzer_response";
        scan.CompletedAtUtc = DateTimeOffset.UtcNow;
        await db.SaveChangesAsync(CancellationToken.None);
        return Results.Problem("Static analysis returned an invalid response.", statusCode: 502);
    }
});

projects.MapGet("/{projectId:guid}/scans", async (
    Guid projectId, ClaimsPrincipal principal, AppDbContext db, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();

    var items = await db.Scans.AsNoTracking()
        .Where(scan => scan.ProjectId == projectId && scan.Project!.OwnerId == ownerId)
        .OrderByDescending(scan => scan.CreatedAtUtc)
        .Select(scan => new ScanResponse(scan.Id, scan.ProjectId, scan.Status, scan.Engine,
            scan.CreatedAtUtc, scan.CompletedAtUtc, scan.FindingCount))
        .ToListAsync(cancellationToken);

    return Results.Ok(items);
});

projects.MapGet("/{projectId:guid}/scans/{scanId:guid}", async (
    Guid projectId, Guid scanId, ClaimsPrincipal principal, AppDbContext db, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();

    var scan = await db.Scans.AsNoTracking()
        .Where(item => item.Id == scanId && item.ProjectId == projectId && item.Project!.OwnerId == ownerId)
        .Select(item => new ScanResponse(item.Id, item.ProjectId, item.Status, item.Engine,
            item.CreatedAtUtc, item.CompletedAtUtc, item.FindingCount))
        .SingleOrDefaultAsync(cancellationToken);

    return scan is null ? Results.NotFound() : Results.Ok(scan);
});

projects.MapGet("/{projectId:guid}/scans/{scanId:guid}/findings", async (
    Guid projectId, Guid scanId, ClaimsPrincipal principal, AppDbContext db, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();

    var scanExists = await db.Scans.AnyAsync(
        item => item.Id == scanId && item.ProjectId == projectId && item.Project!.OwnerId == ownerId,
        cancellationToken);
    if (!scanExists) return Results.NotFound();

    var findings = await db.Findings.AsNoTracking()
        .Where(finding => finding.ScanId == scanId)
        .OrderBy(finding => finding.FilePath)
        .ThenBy(finding => finding.StartLine)
        .Select(finding => new FindingResponse(finding.Id, finding.RuleId, finding.FilePath,
            finding.StartLine, finding.EndLine, finding.Severity, finding.Message, finding.Source))
        .ToListAsync(cancellationToken);

    return Results.Ok(findings);
});


projects.MapPost("/{projectId:guid}/findings/{findingId:guid}/analyze", async (
    Guid projectId, Guid findingId, ClaimsPrincipal principal, AppDbContext db,
    IHttpClientFactory clients, IConfiguration configuration, CancellationToken cancellationToken) =>
{
    var ownerId = GetUserId(principal);
    if (ownerId is null) return Results.Unauthorized();
    var finding = await db.Findings.AsNoTracking()
        .Where(item => item.Id == findingId && item.Scan!.ProjectId == projectId && item.Scan.Project!.OwnerId == ownerId)
        .Select(item => new { item.Id, item.RuleId, item.FilePath, item.StartLine, item.EndLine, item.Severity, item.Message, item.Source })
        .SingleOrDefaultAsync(cancellationToken);
    if (finding is null) return Results.NotFound();

    var existing = await db.FindingAnalyses.AsNoTracking()
        .Where(item => item.FindingId == findingId)
        .OrderByDescending(item => item.CreatedAtUtc)
        .Select(item => new FindingAnalysisResponse(item.Id, item.FindingId, item.Provider, item.Model,
            item.Summary, item.Risk, item.Explanation, item.Remediation, item.Limitations, item.CreatedAtUtc))
        .FirstOrDefaultAsync(cancellationToken);
    if (existing is not null) return Results.Ok(existing);
    if (!configuration.GetValue<bool>("AI:Enabled"))
        return Results.StatusCode(StatusCodes.Status503ServiceUnavailable);

    try
    {
        var analyzer = clients.CreateClient("analyzer");
        using var response = await analyzer.PostAsJsonAsync("api/v1/analyze-finding", new
        {
            rule_id = finding.RuleId, file_path = finding.FilePath, start_line = finding.StartLine,
            end_line = finding.EndLine, severity = finding.Severity, message = finding.Message, source = finding.Source
        }, cancellationToken);
        if (!response.IsSuccessStatusCode)
            return Results.Problem("AI analysis is unavailable; the original scanner finding remains unchanged.", statusCode: 502);
        var result = await response.Content.ReadFromJsonAsync<AnalyzerFindingAnalysis>(
            new JsonSerializerOptions(JsonSerializerDefaults.Web), cancellationToken);
        if (result is null) return Results.Problem("AI analysis returned an invalid response.", statusCode: 502);
        var analysis = new FindingAnalysis
        {
            Id = Guid.NewGuid(), FindingId = findingId, Provider = Limit(result.Provider, 80),
            Model = Limit(result.Model, 120), Summary = Limit(result.Summary, 1000),
            Risk = Limit(result.Risk, 30), Explanation = Limit(result.Explanation, 4000),
            Remediation = Limit(result.Remediation, 4000), Limitations = Limit(result.Limitations, 2000),
            CreatedAtUtc = DateTimeOffset.UtcNow
        };
        db.FindingAnalyses.Add(analysis);
        await db.SaveChangesAsync(cancellationToken);
        return Results.Ok(new FindingAnalysisResponse(analysis.Id, analysis.FindingId, analysis.Provider,
            analysis.Model, analysis.Summary, analysis.Risk, analysis.Explanation, analysis.Remediation,
            analysis.Limitations, analysis.CreatedAtUtc));
    }
    catch (HttpRequestException)
    {
        return Results.Problem("AI analysis service is unavailable.", statusCode: 503);
    }
    catch (JsonException)
    {
        return Results.Problem("AI analysis response could not be validated.", statusCode: 502);
    }
});

app.Run();

static string? GetUserId(ClaimsPrincipal principal) =>
    principal.FindFirstValue(ClaimTypes.NameIdentifier) ?? principal.FindFirstValue("sub");

static string Limit(string? value, int maxLength)
{
    var normalized = string.IsNullOrWhiteSpace(value) ? "unspecified" : value.Trim();
    return normalized.Length <= maxLength ? normalized : normalized[..maxLength];
}

public sealed record CreateProjectRequest(string Name);
public sealed record ProjectResponse(Guid Id, string Name, DateTimeOffset CreatedAtUtc);
public sealed record ScanResponse(Guid Id, Guid ProjectId, string Status, string Engine,
    DateTimeOffset CreatedAtUtc, DateTimeOffset? CompletedAtUtc, int FindingCount);
public sealed record FindingResponse(Guid Id, string RuleId, string FilePath, int StartLine,
    int EndLine, string Severity, string Message, string Source);
public sealed record AnalyzerScanResponse(string ScanId, string Status, string Engine,
    int FindingCount, List<AnalyzerFinding> Findings);
public sealed record AnalyzerFinding(string RuleId, string Path, int StartLine, int EndLine,
    string Severity, string Message, string Source);
public sealed record AnalyzerFindingAnalysis(string Provider, string Model, string Summary, string Risk,
    string Explanation, string Remediation, string Limitations);
public sealed record FindingAnalysisResponse(Guid Id, Guid FindingId, string Provider, string Model,
    string Summary, string Risk, string Explanation, string Remediation, string Limitations, DateTimeOffset CreatedAtUtc);

public partial class Program { }
