# Phase 3 — Identity, PostgreSQL and project ownership

## Implemented in this phase

- ASP.NET Core Identity API endpoints for registration and login, backed by PostgreSQL.
- Identity password policy: 12 characters, upper/lowercase, digit and symbol; five failed attempts trigger a 15-minute lockout.
- Authenticated project endpoints. Every list/read query is constrained by the authenticated owner ID.
- Project owner foreign key with cascade deletion and an owner/creation-time index.
- PostgreSQL is reachable only on the Compose internal network; its data is stored in a named volume.
- Analyzer remains private. Do not publish its port in the base Compose file.

## First-time local setup (PowerShell)

1. Copy the environment template and replace the database password with a long random value:

   ```powershell
   Copy-Item .env.example .env
   notepad .env
   ```

2. Start the services:

   ```powershell
   docker compose -f compose.yaml -f compose.debug.yaml up --build -d
   ```

3. Install the EF Core command-line tool if needed, then generate and apply the initial migration from the API project directory. Use a local .NET 10 SDK:

   ```powershell
   dotnet tool install --global dotnet-ef --version 10.0.0
   $env:ConnectionStrings__Database = "Host=localhost;Port=5433;Database=codereviewer;Username=codereviewer;Password=YOUR_LOCAL_PASSWORD"
   dotnet ef migrations add InitialIdentityAndProjects
   dotnet ef database update
   ```

   Run those commands from `src/backend/CodeReviewer.Api`. Replace `YOUR_LOCAL_PASSWORD` with the value in `.env`. The database port is bound to loopback only. Commit the generated `Migrations/` files so deployments can apply the same schema.

4. Register an account and receive an Identity bearer token:

   ```powershell
   $body = @{ email = "you@example.com"; password = "Use-A-Long-Unique-Password-123!" } | ConvertTo-Json
   $registration = Invoke-RestMethod -Method Post -Uri http://localhost:8080/api/v1/auth/register -ContentType "application/json" -Body $body
   ```

   Then sign in at `POST /api/v1/auth/login?useCookies=false` with the same JSON body. Use the returned `accessToken` as a bearer token for project routes.

5. Create and list only your own projects:

   ```powershell
   $token = "<accessToken from login>"
   $headers = @{ Authorization = "Bearer $token" }
   $project = @{ name = "My first secure review project" } | ConvertTo-Json
   Invoke-RestMethod -Method Post -Uri http://localhost:8080/api/v1/projects/ -Headers $headers -ContentType "application/json" -Body $project
   Invoke-RestMethod -Method Get -Uri http://localhost:8080/api/v1/projects/ -Headers $headers
   ```

## Security notes and limitations

- ASP.NET Core Identity's built-in bearer tokens are proprietary opaque tokens, not JWTs. They are suitable for this first-party API demonstration; do not assume third-party JWT interoperability.
- Registration is currently open. Before public deployment, add email confirmation, abuse controls at the ingress, CAPTCHA or equivalent risk controls where appropriate, and an account recovery policy.
- Add integration tests for registration/login, unauthenticated denial, and cross-user project isolation before calling this feature complete.
- Migrations are intentionally generated with the EF tooling for the exact package/runtime version; do not use EnsureCreated in place of migrations.
- This phase does not yet persist scan records/findings, proxy scan requests to the analyzer, or provide tenant administration.
- Configure trusted forwarded proxies and HTTPS at the real ingress before deployment.
- Do not deploy with the sample password. Keep `.env` out of Git.

This is a development milestone, not a production security certification.
