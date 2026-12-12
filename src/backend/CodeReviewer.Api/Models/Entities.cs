using Microsoft.AspNetCore.Identity;

namespace CodeReviewer.Api.Models;

public sealed class AppUser : IdentityUser
{
}

public sealed class Project
{
    public Guid Id { get; set; }
    public required string OwnerId { get; set; }
    public required string Name { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public ICollection<Scan> Scans { get; set; } = new List<Scan>();
}

public sealed class Scan
{
    public Guid Id { get; set; }
    public Guid ProjectId { get; set; }
    public required string Status { get; set; }
    public required string Engine { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public DateTimeOffset? CompletedAtUtc { get; set; }
    public int FindingCount { get; set; }
    public string? FailureCode { get; set; }
    public Project? Project { get; set; }
    public ICollection<Finding> Findings { get; set; } = new List<Finding>();
}

public sealed class Finding
{
    public Guid Id { get; set; }
    public Guid ScanId { get; set; }
    public required string RuleId { get; set; }
    public required string FilePath { get; set; }
    public int StartLine { get; set; }
    public int EndLine { get; set; }
    public required string Severity { get; set; }
    public required string Message { get; set; }
    public required string Source { get; set; }
    public Scan? Scan { get; set; }
}

public sealed class FindingAnalysis
{
    public Guid Id { get; set; }
    public Guid FindingId { get; set; }
    public required string Provider { get; set; }
    public required string Model { get; set; }
    public required string Summary { get; set; }
    public required string Risk { get; set; }
    public required string Explanation { get; set; }
    public required string Remediation { get; set; }
    public required string Limitations { get; set; }
    public DateTimeOffset CreatedAtUtc { get; set; }
    public Finding? Finding { get; set; }
}
