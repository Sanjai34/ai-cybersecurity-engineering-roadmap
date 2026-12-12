# Phase 1 — Foundation

## Status

Scaffold committed. This is a production-minded starting point, not a production deployment and not yet security-certified.

## Services

- **CodeReviewer.Api** — ASP.NET Core 10 API boundary.
- **Analyzer** — Python FastAPI service boundary.
- **Compose** — local orchestration with read-only root filesystems, dropped Linux capabilities, no-new-privileges, and non-root images.
- **CI** — separate .NET build and Python compile checks.

## Local run

Prerequisites: Docker Desktop with Linux containers.

```powershell
docker compose build
docker compose up
```

Check API: http://localhost:8080/health/live

Stop:
```powershell
docker compose down
```

## Security decisions

1. No uploaded code is executed.
2. No credentials are stored in source control.
3. API and analyzer containers run as non-root.
4. Container root filesystems are read-only; temporary storage is mounted at `/tmp`.
5. Linux capabilities are dropped and privilege escalation is disabled.
6. API rate limiting and baseline response headers are enabled.
7. API documentation is disabled outside Development.

## Before production

Complete these controls before exposing it to users:

- Authentication, authorization, tenant isolation, and secure token/session lifecycle.
- PostgreSQL migrations, encrypted backups, least-privilege DB identity, and retention/deletion policy.
- Strict ZIP upload limits and path traversal-safe extraction.
- Isolated scanner execution with CPU, memory, process, disk, and timeout limits; deny outbound network by default.
- Secret detection/redaction before any external model call.
- Structured logs, metrics, tracing, alerting, and audit events.
- TLS termination and trusted proxy configuration for the actual hosting environment.
- Dependency, container, and IaC scanning; pinned dependencies and image digests.
- Automated unit, integration, authorization, abuse, and disaster-recovery tests.
- Threat model review and independent security testing.

## Next milestone

Implement safe archive intake and scanner orchestration. Do not add AI explanations until scanner evidence is deterministic and normalized.
