# Phase 1 and 2 — Foundation and secure source scanning

## Status

The repository now contains an initial implementation of a two-service scaffold and a ZIP-to-Semgrep scan path. It is not a production deployment, has not yet undergone an independent security review, and must not be exposed to untrusted public traffic until the remaining controls below are completed.

## Services

- **CodeReviewer.Api** — ASP.NET Core API boundary; authentication and business persistence are not implemented yet.
- **Analyzer** — FastAPI upload endpoint, bounded archive intake, and local Semgrep invocation.
- **Semgrep rules** — local rules only; the scan does not use remote auto-config.
- **Compose** — non-root images, read-only root filesystems, dropped Linux capabilities, no-new-privileges, internal-only service network, and CPU/memory/process limits.
- **CI** — .NET build plus Python tests.

## Run locally

Prerequisites: Docker Desktop with Linux containers.

```powershell
docker compose build
docker compose up
```

Health check:
- API: http://localhost:8080/health/live

Submit a test archive:
```powershell
curl.exe -X POST http://localhost:8000/api/v1/scans -F "file=@sample.zip"
```

The analyzer is intentionally not published to the host in Compose. For a local test, use a temporary port mapping on the analyzer service or invoke it from an internal test client. Do not publish it on a public interface.

Stop:
```powershell
docker compose down
```

## Secure archive intake

The analyzer:
- Reads the upload in bounded chunks and rejects archives larger than 10 MiB.
- Limits archive entries, individual expanded file size, total expanded size, compression ratio, and path depth.
- Rejects absolute paths, parent traversal, drive-qualified paths, backslashes, duplicate paths, symbolic links, special files, and encrypted entries.
- Extracts only recognized source/configuration suffixes using explicit file writes; it never calls `extractall`.
- Deletes temporary upload and extraction workspaces when the request finishes.
- Never executes uploaded source code.

The API response includes normalized rule ID, file path, line range, severity, and message. Raw scanner output and stderr are not returned.

## Scanner controls

- Semgrep runs with a local rules directory, metrics/version checks disabled, a per-file timeout, a bounded target size, a single worker, and a process-level deadline.
- Scanner failures return an error; they are never reported as a successful clean scan.
- The initial rules are demonstration rules and are not a complete security policy.
- A clean scan does not prove that the submitted code is secure.

## Production blockers

Do not deploy this as a public multi-user service until all of these are implemented and verified:

1. Authentication, authorization, tenant isolation, CSRF/session protections where applicable, and audit logging.
2. PostgreSQL persistence, migrations, least-privilege DB access, backup/restore testing, and retention/deletion controls.
3. A reverse proxy/API gateway enforcing a request-body limit before multipart parsing; rate limits per authenticated principal and tenant.
4. A dedicated scanner worker or sandbox with enforced CPU, memory, disk, process, syscall, and wall-clock limits. Compose limits are development guardrails, not a complete hostile-code sandbox.
5. Network egress denial at the infrastructure layer for scanner workloads; local rules alone do not enforce network isolation.
6. Pinned and hashed dependencies, base-image digests, SBOM generation, vulnerability scanning, and signed build artifacts.
7. Structured logs, metrics, tracing, alerts, and safe operational error handling.
8. Secret detection and redaction before any external AI provider receives evidence.
9. Unit, integration, fuzz, archive-abuse, authorization, tenant-isolation, load, and recovery tests.
10. Threat-model review, penetration testing, and an incident response/retention plan.

## Next milestone

Add persistent scan lifecycle and authentication. Keep the AI explanation provider disabled until deterministic scanner findings, authorization boundaries, and evidence minimization are in place.
