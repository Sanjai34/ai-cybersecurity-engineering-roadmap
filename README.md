# AI + Cybersecurity Engineering Roadmap

A practical portfolio covering application security, AI engineering, and AI security.

**Purpose:** Build demonstrable skills through structured learning, safe labs, and engineering projects. This repository documents learning and personal projects; it does not claim professional AI or cybersecurity work experience.

## Direction

Build on backend experience with C#, ASP.NET Core, Python, and SQL toward a hybrid profile: secure software development + AI application engineering + LLM security.

## Repository map

- [01-learning-material](01-learning-material/README.md): notes, examples, exercises, and labs.
- [02-projects](02-projects/README.md): projects with requirements, architecture, testing, and deployment documentation.
- [03-resource-library](03-resource-library/README.md): curated official and free learning resources.

## Learning sequence

1. Programming, Git, Linux, networking, and HTTP fundamentals.
2. Cybersecurity foundations and web application security.
3. OWASP Top 10, secure coding, authentication, and API security.
4. Python for AI, ML fundamentals, LLMs, and RAG.
5. LLM threats, prompt injection, and AI red teaming.
6. Build, test, document, and deploy portfolio projects.

## Implementation status

Implemented so far: ASP.NET Core Identity authentication, owner-scoped projects, PostgreSQL persistence models, secure ZIP intake, Semgrep scanning, persisted scan findings, optional AI finding explanations, and a browser dashboard for project/scan/finding workflows. GitHub Actions validates the Python analyzer, .NET build, and dashboard JavaScript. This remains an engineering prototype, not a production deployment: generated EF migrations, dedicated scanner sandboxing, integration and browser tests, full observability, production TLS, retention controls, and independent security validation are still outstanding.

- [Foundation architecture and local run instructions](docs/architecture/phase-1-foundation.md)
- [API source](src/backend/CodeReviewer.Api/)
- [Analyzer source and tests](src/analyzer/)

## Phase 6 — Security dashboard

A browser-based dashboard for project management, ZIP scanning, scan history, severity summaries, findings, and optional AI explanations. See [dashboard setup](src/dashboard/README.md). With database migrations applied and the Compose environment configured, start the stack using `docker compose up --build -d` and open `http://localhost:3000`.

## Flagship project

**AI Security Code Reviewer:** a platform combining deterministic static analysis with evidence-grounded AI explanations. Static analysis identifies candidate issues; AI explains findings and suggests remediation. AI output is not proof, and patches are never applied automatically.

See [project specification](02-projects/01-ai-security-code-reviewer/README.md).

## Engineering principles

- Prefer official documentation and reproducible labs.
- Keep findings evidence-backed; distinguish confirmed issues from hypotheses.
- Never execute uploaded source code.
- Treat repository content and comments as untrusted AI input.
- Never commit secrets, credentials, tokens, or personal data.
- Add tests, threat models, limitations, and setup instructions.
- Document only features actually implemented and tested.

## License

No license selected yet. Until one is added, all rights are reserved by default.
