# Phase 4 — Persistent scans and authenticated analyzer integration

## What this phase adds

- Authenticated scan creation under an owned project.
- Raw ZIP upload to the .NET API with a 10 MiB streaming limit.
- A persisted scan lifecycle: running, completed, or failed.
- .NET-to-FastAPI communication over the private Compose network.
- Shared-token authentication on the analyzer endpoint.
- Persisted, normalized Semgrep findings with a maximum of 1,000 stored findings per scan.
- Owner-scoped scan history, scan detail, and finding retrieval endpoints.
- Generic failure responses; raw analyzer output and source excerpts are not returned to clients.

The API does not execute uploaded source. The analyzer still applies the ZIP intake checks and runs Semgrep. AI explanations are not part of this phase.

## Database migration

Run commands from `src/backend/CodeReviewer.Api`. Start PostgreSQL first with the Compose stack.

If the Phase 3 initial migration does not exist yet, create it before the new migration:

```powershell
dotnet tool install --global dotnet-ef --version 10.0.16
$env:ConnectionStrings__Database = "Host=localhost;Port=5433;Database=codereviewer;Username=codereviewer;Password=YOUR_LOCAL_PASSWORD"
dotnet ef migrations add InitialIdentityAndProjects
dotnet ef migrations add AddScansAndFindings
dotnet ef database update
```

If you already generated and committed `InitialIdentityAndProjects`, run only:

```powershell
dotnet ef migrations add AddScansAndFindings
dotnet ef database update
```

Commit the generated `Migrations/` directory. Do not use `EnsureCreated` as a substitute for migrations. If the Phase 3 database was already created from a local migration, ensure that exact migration is committed before sharing or deploying the project.

## Configure local secrets

From the repository root:

```powershell
Copy-Item .env.example .env
python -c "import secrets; print(secrets.token_urlsafe(48))"
```

Put a unique random value into `POSTGRES_PASSWORD` and another unique random value into `ANALYZER_SHARED_TOKEN`. Do not commit `.env`.

Start or rebuild the stack:

```powershell
docker compose -f compose.yaml -f compose.debug.yaml up --build -d
```

The base Compose file does not publish the analyzer. The debug override used in this local guide publishes it only on 127.0.0.1:8001 for manual testing; do not use that override in deployment. Only the .NET API is intended to be publicly reachable. PostgreSQL is bound to loopback port 5433 for local migration tooling; remove that port mapping in deployment.

## API routes

All project and scan routes require the ASP.NET Core Identity bearer token.

| Method | Route | Purpose |
|---|---|---|
| POST | `/api/v1/projects/{projectId}/scans` | Upload ZIP and start a scan |
| GET | `/api/v1/projects/{projectId}/scans` | List scan history for an owned project |
| GET | `/api/v1/projects/{projectId}/scans/{scanId}` | Get scan status and summary |
| GET | `/api/v1/projects/{projectId}/scans/{scanId}/findings` | List persisted findings |

The scan upload body is the raw ZIP file with `Content-Type: application/zip`; it is not multipart at the public .NET API boundary.

## End-to-end smoke test (PowerShell)

Register and sign in using the Identity endpoints described in the Phase 3 guide. Then:

```powershell
$base = "http://localhost:8080"
$token = "<accessToken from login response>"
$headers = @{ Authorization = "Bearer $token" }

$projectBody = @{ name = "Security review demo" } | ConvertTo-Json
$project = Invoke-RestMethod -Method Post -Uri "$base/api/v1/projects/" -Headers $headers -ContentType "application/json" -Body $projectBody
$projectId = $project.id

# Create sample.zip containing source files, then upload the raw ZIP body.
$scan = Invoke-RestMethod -Method Post -Uri "$base/api/v1/projects/$projectId/scans" -Headers $headers -InFile ".\sample.zip" -ContentType "application/zip"
$scanId = $scan.id

Invoke-RestMethod -Method Get -Uri "$base/api/v1/projects/$projectId/scans/$scanId" -Headers $headers
Invoke-RestMethod -Method Get -Uri "$base/api/v1/projects/$projectId/scans/$scanId/findings" -Headers $headers
```

A rejected archive returns a client error. Analyzer unavailability, timeout, or malformed responses mark the scan as failed; they are not reported as successful clean scans.

## Security properties and remaining work

- The API checks project ownership before accepting a scan and every read query is scoped through the owning project.
- The API caps uploads at 10 MiB while streaming the request into bounded memory. The analyzer independently enforces archive limits.
- The analyzer requires a constant-time comparison of the shared internal token. Keep the token secret and rotate it by updating both services.
- Only a fixed internal analyzer URL is configured; user input cannot select an analyzer host.
- Findings are capped at 1,000 per scan and individual fields are length-limited before persistence.
- Source files are temporary in the analyzer and are not persisted by this phase. Scan metadata and findings remain in PostgreSQL until explicitly deleted or a retention policy is implemented.
- This synchronous scan flow holds an API request open while Semgrep runs. A durable queue, worker isolation, cancellation policy, stale-running scan recovery, and per-user quotas are future hardening work.
- Add .NET integration tests for authentication, cross-user isolation, upload limits, failure persistence, and database migrations before calling this complete.
- Add database-backed readiness checks, structured logs, metrics, tracing, backups, retention/deletion controls, and independent security testing before production deployment.

This is a portfolio development milestone, not a production security certification. A clean static-analysis result does not prove that code is secure.
