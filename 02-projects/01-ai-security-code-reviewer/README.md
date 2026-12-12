# AI Security Code Reviewer

**Status:** Planned — specification and architecture baseline.

## Problem and goal

Build a web platform that accepts a source-code ZIP, runs deterministic static analysis, stores findings, and optionally generates evidence-grounded explanations and remediation suggestions.

## Initial scope

- Authenticated users, projects, and project ownership
- ZIP upload with strict size and file-count limits
- Safe archive extraction with path traversal protection
- Semgrep static analysis and normalized findings
- Scan history and findings dashboard
- Optional AI explanations using a strict output schema
- Automated tests and CI

Out of scope initially: arbitrary Git URL cloning, executing uploaded code, automatic patch application, or sending complete repositories to an LLM.

## Proposed stack

- ASP.NET Core Web API: authentication, projects, scan lifecycle, authorization, reports
- Python FastAPI: scanner orchestration, finding normalization, AI adapter
- Semgrep: deterministic static analysis
- PostgreSQL: users, projects, scans, findings, explanations, artifact metadata
- React + TypeScript: dashboard
- Docker Compose and GitHub Actions

Start without Redis; add a queue only when measured workload requires it.

## Processing flow

1. Authenticate user and create project.
2. Validate upload type, size, ownership, and quotas.
3. Inspect and extract archive into an isolated temporary workspace.
4. Run scanner with restricted privileges and resource limits.
5. Normalize and persist findings.
6. Optionally send minimized relevant evidence to an AI provider.
7. Validate AI response against a strict schema.
8. Display scanner evidence separately from AI interpretation.

## Security requirements

- Never execute uploaded source files.
- Prevent ZIP Slip by validating resolved extraction paths.
- Enforce archive size, expanded size, file count, nesting, and timeout limits.
- Reject malformed archives and unsupported file types.
- Run scanners as non-root with minimal filesystem access and no unnecessary network.
- Enforce project-level authorization on every endpoint.
- Redact secrets before external model calls.
- Treat code, comments, filenames, and scanner output as untrusted; they may contain prompt injection.
- Keep scanner evidence separate from AI-generated interpretation.
- If AI output is invalid, retry once or show scanner findings without AI text.
- AI suggestions require human review and tests; never apply patches automatically.
- Define artifact retention and deletion behavior.

## Initial data model

- User
- Project
- Scan
- Finding
- AIExplanation
- ScanArtifact

Avoid retaining raw secrets or unnecessary source files.

## API outline

| Method | Route | Purpose |
|---|---|---|
| POST | /api/v1/projects | Create project |
| GET | /api/v1/projects | List owned projects |
| POST | /api/v1/scans | Submit ZIP scan |
| GET | /api/v1/scans/{id} | Scan status |
| GET | /api/v1/scans/{id}/findings | List findings |
| GET | /api/v1/findings/{id} | Finding details |
| POST | /api/v1/findings/{id}/explain | Request AI explanation |
| GET | /api/v1/scans/{id}/report | Download report |
| DELETE | /api/v1/scans/{id} | Delete scan and artifacts |

## Milestones

1. Foundation: solution structure, configuration, database, CI.
2. Scanner: safe ZIP handling, Semgrep integration, normalized results.
3. Workflow: scan lifecycle, persistence, authorization, background processing.
4. AI: provider interface, mock provider, evidence minimization, schema validation.
5. Hardening: archive abuse tests, authorization tests, secret redaction, resource limits.
6. UI: projects, scan status, findings, filters, report.
7. Release: integration tests, CI security checks, deployment guide, demo dataset.

## Acceptance criteria

- A valid sample archive produces persisted findings.
- Malicious archive paths cannot write outside the workspace.
- Oversized archives and excessive file counts are rejected.
- Users cannot access another user's projects or findings.
- Scanner failure is never reported as a successful scan.
- AI failure does not hide scanner findings.
- AI suggestions are clearly labeled.
- Setup and tests work from a clean checkout.

## References

- https://semgrep.dev/docs/
- https://owasp.org/www-project-top-ten/
- https://owasp.org/www-project-top-10-for-large-language-model-applications/
- https://learn.microsoft.com/en-us/aspnet/core/
- https://fastapi.tiangolo.com/

## Implementation log

Update this section with completed work, commits, tests, and known issues. Do not mark planned milestones complete prematurely.


## Phase 5 — AI finding analysis

Optional AI explanations for persisted Semgrep findings are documented in [Phase 5 architecture](../../../docs/architecture/phase-5-ai-finding-analysis.md). AI is disabled by default; it receives finding metadata only, and never changes scanner findings or applies patches.
