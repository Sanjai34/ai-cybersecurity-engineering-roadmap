# Phase 6 — Security dashboard

A lightweight browser dashboard for the existing ASP.NET Core API. It supports Identity registration/login, owned project selection, ZIP upload, scan history, finding/severity views, and optional AI explanations.

## Run

Apply the EF Core migrations and start the API, analyzer, and PostgreSQL using the root Compose instructions. Then open http://localhost:3000 after running:

```powershell
docker compose up --build -d
```

The nginx dashboard proxies /api and /health to the API, so browser CORS configuration is not needed. The API remains available on localhost:8080 for local API testing.

The session bearer token is stored in sessionStorage for the current browser tab. AI analysis remains disabled unless explicitly configured. This dashboard is a prototype; add automated browser tests, accessibility review, TLS, and security testing before public deployment.
