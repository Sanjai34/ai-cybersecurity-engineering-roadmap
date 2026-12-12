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
}
