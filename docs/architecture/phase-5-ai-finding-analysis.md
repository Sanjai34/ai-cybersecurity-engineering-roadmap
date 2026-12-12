# Phase 5 — AI-powered security finding analysis

## Scope

Phase 5 adds optional AI explanations for findings already persisted by Semgrep. Semgrep remains authoritative for detection and scanner severity. AI does not create findings, change scanner severity, inspect or execute uploaded code, or apply fixes.

## Data flow

1. The authenticated API verifies that the finding belongs to a project owned by the caller.
2. The API sends only stored finding metadata to the private analyzer service.
3. The analyzer redacts common secret patterns in the rule ID, path, and scanner message.
4. The analyzer calls an OpenAI-compatible chat-completions endpoint with instructions treating finding data as untrusted.
5. Returned JSON is validated against a strict Pydantic schema and bounded field lengths.
6. The API stores analysis separately; the original scanner evidence is never overwritten.

No source-code excerpt is sent to the model in this phase. This reduces data exposure but means explanations may be incomplete; the model must state that limitation.

## API

POST /api/v1/projects/{projectId}/findings/{findingId}/analyze

Requires the user's bearer token. The finding must belong to the specified project and authenticated owner. A previously stored analysis is returned rather than generating repeated provider calls.

The endpoint returns 503 when AI is disabled, 502 for provider/response failures, and does not alter the Semgrep finding.

## Configuration

AI is disabled by default. Set these values in the untracked local .env only when deliberately enabling external AI processing:

- AI_ENABLED=true
- AI_PROVIDER=openai-compatible
- AI_BASE_URL=https://api.openai.com/v1
- AI_MODEL=<provider-supported-model>
- AI_API_KEY=<secret>

The provider receives finding metadata. Do not use this mode with sensitive repositories unless your organization's data-handling requirements permit the selected provider. Never commit .env or provider credentials. Use a trusted provider endpoint; the base URL is operator-controlled.

## Migration

A new FindingAnalyses table is required. From src/backend/CodeReviewer.Api, after starting PostgreSQL:

```powershell
dotnet tool install --global dotnet-ef --version 10.0.16
$env:ConnectionStrings__Database = "Host=localhost;Port=5433;Database=codereviewer;Username=codereviewer;Password=YOUR_LOCAL_PASSWORD"
dotnet ef migrations add AddFindingAnalyses
dotnet ef database update
```

Commit the generated Migrations/ files.

## Security and limitations

- Redaction uses heuristics and cannot guarantee removal of every secret. It is not a substitute for a secret scanner or data-loss-prevention policy.
- Only finding metadata is sent; no source code is sent.
- Finding fields are untrusted prompt data. Prompt-injection defenses are not absolute.
- Provider output is schema-validated and size-bounded, but may still be inaccurate or unsafe.
- AI risk is an advisory qualitative assessment; Semgrep severity remains unchanged.
- Remediation is guidance only. A human must review and test any change.
- AI calls are synchronous and have a 25-second provider timeout. No background queue, retries, usage quotas, or cost controls are implemented.
- The OpenAI-compatible adapter has not been validated against every provider.
- Do not describe this application as production-ready. Integration tests, privacy review, provider-specific testing, rate/cost limits, retention policy, and independent security testing remain necessary.
