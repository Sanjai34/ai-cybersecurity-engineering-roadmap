# Phase 7 — Automated testing, security validation and reliability

## Scope

Phase 7 strengthens the existing prototype without claiming production readiness. It adds focused scanner contract tests, security analysis automation, and a repeatable validation checklist.

## Added in this phase

- Unit tests for Semgrep output normalization, missing executable, malformed JSON, and scanner process failure.
- GitHub CodeQL analysis for C#, Python, and JavaScript.
- CI continues to run the .NET Release build, analyzer tests/compile, and dashboard JavaScript syntax check.

## Local validation (PowerShell)

Run from the repository root:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r src/analyzer/requirements-dev.txt
python -m pytest -q src/analyzer/tests
python -m compileall -q src/analyzer/app
dotnet restore src/backend/CodeReviewer.Api/CodeReviewer.Api.csproj
dotnet build src/backend/CodeReviewer.Api/CodeReviewer.Api.csproj --configuration Release --no-restore
node --check src/dashboard/app.js
docker compose config
```

## Security validation matrix

| Area | Validation | Expected result |
|---|---|---|
| ZIP intake | Parent traversal, absolute paths, drive paths, symlinks | Rejected |
| ZIP limits | Oversized archive, too many entries, expanded-size limit | Rejected before scanning |
| Scanner | Missing binary, invalid JSON, timeout, non-zero engine failure | Scan fails; never reported as clean |
| Analyzer API | Missing/incorrect internal token | 401 |
| API authorization | User A requests User B project/scan/finding | No data disclosure |
| Upload endpoint | Wrong content type and oversized body | Rejected |
| AI analysis | Prompt injection in code/comments and secret-like values | Treated as untrusted; secrets redacted; output schema validated |
| Dashboard | Unauthenticated API actions and expired session | Redirect/login or clear authorization failure |
| Runtime | Container starts with read-only filesystem and dropped capabilities | No privilege escalation; expected health checks pass |

## Manual API isolation test

Create two accounts. Create a project under each account. Authenticate as account A and attempt to list/read account B's project and its scans. The request must not disclose account B's resources. Repeat for findings and AI analysis endpoints.

## Current known gaps — do not mark these as complete

- No .NET integration-test project or browser end-to-end suite yet.
- EF Core migrations still need to be generated, reviewed, committed, and tested against a clean PostgreSQL database.
- Scan execution is synchronous; durable background queueing and stale-running recovery are not implemented.
- Semgrep still runs in the analyzer container. A dedicated sandbox/worker with stronger isolation is required before accepting untrusted public uploads.
- No retention/deletion workflow, production TLS deployment, full observability, load/fuzz testing, or independent penetration test.
- CodeQL and CI results must be inspected in GitHub Actions; adding a workflow does not mean a scan has passed.
- A clean static-analysis result is not proof that code is secure. Findings and AI suggestions require human review and tests.

## Exit criteria

Phase 7 is complete only after local commands pass, all GitHub Actions jobs are green, database migrations work on a clean database, and manual cross-account authorization tests pass. Record actual results and dates in the project README; never report an unrun test as passed.
