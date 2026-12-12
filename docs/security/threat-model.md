# Initial Threat Model — Source Code Scanner

## Scope

This model covers the current ZIP upload → bounded extraction → local Semgrep scan path. It is a starting point for review, not a completed security assessment.

## Assets

- Uploaded source archives and extracted files.
- Scanner process and host/container resources.
- Scan results, paths, and source-derived messages.
- Future user identity, project ownership, and persisted scan records.
- Secrets accidentally included in submitted source code.

## Trust boundaries

1. Internet/client to upload API.
2. Multipart parser and temporary upload storage.
3. ZIP metadata and archive contents to extraction workspace.
4. Extracted untrusted files to Semgrep parser/rule engine.
5. Scanner output to API response.
6. Future API to database and optional AI provider.

## Threats and current controls

| Threat | Current control | Remaining risk |
|---|---|---|
| ZIP Slip / path traversal | Reject absolute, parent, drive-qualified, and backslash paths; resolved-path containment check | Add fuzzing and platform-specific tests |
| ZIP bomb / resource exhaustion | Upload, entry, per-file, expanded-size, ratio, and path-depth limits | Reverse proxy body limit and hard resource sandbox still required |
| Symlink/special-file abuse | Reject symlinks and special file modes | Add malformed archive fuzz corpus |
| Source execution | Uploaded code is never executed | Scanner itself parses attacker-controlled input |
| Scanner hang | Per-rule timeout and overall subprocess deadline | Enforce hard CPU/memory/process limits in isolated worker |
| Scanner output leakage | Normalize selected fields; do not return raw stdout/stderr | Validate and bound all fields and result count |
| Supply-chain compromise | Dependabot update configuration | Pin/hash dependencies, scan images, generate SBOM, verify build provenance |
| Unauthorized scan access | Not implemented | Authentication, authorization, tenant isolation, and audit trail are blockers |
| AI prompt injection / secret disclosure | AI provider is not connected | Add content minimization, secret redaction, prompt isolation, and human review before AI integration |

## Required production architecture

- Put the API behind a TLS-terminating ingress that enforces a request-body limit before multipart parsing.
- Authenticate every user and authorize every project/scan operation against tenant ownership.
- Run scans in ephemeral, isolated workers with non-root identity, read-only filesystem, bounded scratch storage, CPU/memory/process/time quotas, and default-deny network egress.
- Persist scan state transactionally and record audit events without logging source code or secrets.
- Apply retention and deletion policies to uploads, extracted files, findings, and backups.
- Keep AI explanations disabled until evidence is minimized and secrets are redacted.
- Perform dependency/image scanning, fuzz testing, penetration testing, and recovery testing before release.

## Security invariants

1. Never execute submitted source code.
2. Never trust archive names, metadata, file contents, or scanner output.
3. A scanner error is never a successful clean scan.
4. AI output, when later added, is advisory and never automatically applied.
5. A clean static-analysis result is not proof of security.
