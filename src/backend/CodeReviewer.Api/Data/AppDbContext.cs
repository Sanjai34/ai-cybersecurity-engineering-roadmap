using CodeReviewer.Api.Models;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

namespace CodeReviewer.Api.Data;

public sealed class AppDbContext(DbContextOptions<AppDbContext> options)
    : IdentityDbContext<AppUser>(options)
{
    public DbSet<Project> Projects => Set<Project>();
    public DbSet<Scan> Scans => Set<Scan>();
    public DbSet<Finding> Findings => Set<Finding>();

    protected override void OnModelCreating(ModelBuilder builder)
    {
        base.OnModelCreating(builder);

        builder.Entity<Project>(entity =>
        {
            entity.HasKey(project => project.Id);
            entity.Property(project => project.Name).HasMaxLength(100).IsRequired();
            entity.Property(project => project.OwnerId).HasMaxLength(450).IsRequired();
            entity.HasIndex(project => new { project.OwnerId, project.CreatedAtUtc });
            entity.HasOne<AppUser>()
                .WithMany()
                .HasForeignKey(project => project.OwnerId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<Scan>(entity =>
        {
            entity.HasKey(scan => scan.Id);
            entity.Property(scan => scan.Status).HasMaxLength(20).IsRequired();
            entity.Property(scan => scan.Engine).HasMaxLength(40).IsRequired();
            entity.Property(scan => scan.FailureCode).HasMaxLength(80);
            entity.HasIndex(scan => new { scan.ProjectId, scan.CreatedAtUtc });
            entity.HasOne(scan => scan.Project)
                .WithMany(project => project.Scans)
                .HasForeignKey(scan => scan.ProjectId)
                .OnDelete(DeleteBehavior.Cascade);
        });

        builder.Entity<Finding>(entity =>
        {
            entity.HasKey(finding => finding.Id);
            entity.Property(finding => finding.RuleId).HasMaxLength(200).IsRequired();
            entity.Property(finding => finding.FilePath).HasMaxLength(500).IsRequired();
            entity.Property(finding => finding.Severity).HasMaxLength(20).IsRequired();
            entity.Property(finding => finding.Message).HasMaxLength(2000).IsRequired();
            entity.Property(finding => finding.Source).HasMaxLength(40).IsRequired();
            entity.HasIndex(finding => new { finding.ScanId, finding.Severity });
            entity.HasOne(finding => finding.Scan)
                .WithMany(scan => scan.Findings)
                .HasForeignKey(finding => finding.ScanId)
                .OnDelete(DeleteBehavior.Cascade);
        });
    }
}
