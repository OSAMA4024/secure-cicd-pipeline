
# Secure CI/CD Pipeline

## Project Overview

A Secure CI/CD Pipeline with Automated Policy Gates and a Unified Risk-Scoring Dashboard.

## Security Tools

1. Gitleaks - Secret Detection
2. Semgrep - Static Application Security Testing (SAST)
3. Trivy - Vulnerability Scanning
4. Checkov - Infrastructure as Code Security
5. OWASP ZAP - Dynamic Application Security Testing (DAST)
6. Syft - Software Bill of Materials (SBOM)

## Main Features

- Automated security scanning
- Security report generation
- Automated policy gates
- Unified risk-scoring dashboard
- CI/CD integration using GitHub Actions

## Technologies

- GitHub Actions
- Docker
- Python
- OWASP Juice Shop
- Security Scanning Tools

## Project Status

Week 1 - Environment Setup
# secure-cicd-pipeline

## Architecture and data flow

The backend is a FastAPI service backed by PostgreSQL. The dashboard is the
existing TanStack Start/React application in
`dashboard/sbom-risk-compass-main`. Scanner reports are uploaded as JSON and
processed in this order:

`Scan → Upload → Normalize → Deduplicate → Enrich → Score → Classify → Compare → Policy → Release decision`

Gitleaks, Semgrep, Trivy, Checkov, OWASP ZAP, and Syft jobs are defined in
`.github/workflows/ci.yml`. Syft components are stored separately from
vulnerability findings. Policy evaluation uses OPA or Conftest when available;
if neither can run, evaluation is recorded as unavailable and returns a
fail-closed `BLOCK` decision. A release decision records a policy outcome; it
does not itself deploy or stop an external deployment.

## Local setup

1. Start PostgreSQL and create the database/user. Copy
   `backend/.env.example` to `backend/.env`, then set `DATABASE_URL` to the
   PostgreSQL connection string and create an authentication secret:

   ```sh
   openssl rand -hex 32
   ```

   Put the generated value in `AUTH_TOKEN_SECRET`. Do not commit `.env`.
   Keep `EXTERNAL_ENRICHMENT_ENABLED=false` when running offline.

2. Apply migrations 001–003 to a new database in numerical order. For an
   existing database already at migration 003, review and apply only
   `backend/migrations/004_authentication_and_applications.sql`. The migration
   is additive: it preserves old records and leaves their `application_id`
   unset. Do not apply a migration twice by assumption; the repository does
   not currently maintain a migration ledger.

3. Start the API:

   ```sh
   cd backend
   python -m pip install -r requirements.txt
   uvicorn app.main:app --reload
   ```

   API docs are served at `http://127.0.0.1:8000/docs`. Health endpoints are
   `/health` and `/database/health`.

4. Configure the dashboard with
   `dashboard/sbom-risk-compass-main/.env`:

   ```dotenv
   VITE_API_BASE_URL=http://127.0.0.1:8000
   ```

   Then run:

   ```sh
   cd dashboard/sbom-risk-compass-main
   bun install --frozen-lockfile
   bun run dev
   ```

   The backend CORS allowlist includes the local Vite origins on ports 5173
   and 8080. Use HTTPS and a deployment-specific CORS allowlist outside local
   development.

## Authentication and application workflow

Create an account in the dashboard or through `POST /auth/register`, then
sign in through `POST /auth/login`. The dashboard keeps the short-lived bearer
token in browser `sessionStorage` and lets the signed-in user register and
switch between applications. Application-scoped requests include
`Authorization: Bearer <token>` and `X-Application-ID: <owned application UUID>`.
The backend derives the user identity from the verified token and checks
application ownership on protected routes.

A repeatable API demonstration after account creation:

1. `POST /applications` with `{"name":"demo-app"}`.
2. Set the returned application UUID as `X-Application-ID`.
3. `POST /builds` with `{"build_number":"demo-1"}`.
4. Upload a scanner JSON file to
   `POST /reports/upload/{gitleaks|semgrep|trivy|checkov|zap|syft}?build_id=<build UUID>`
   as multipart field `file`, then normalize it with
   `POST /reports/{report UUID}/normalize`.
5. Use `POST /risk/enrich/cvss`, `POST /risk/enrich/epss`,
   `POST /risk/calculate`, and `POST /risk/classify`. Enrichment is optional;
   API outages do not create synthetic scores.
6. Compare builds with
   `POST /builds/{current UUID}/compare/{baseline UUID}`, evaluate policy with
   `POST /policy/evaluate`, and record a release outcome with
   `POST /releases/evaluate`. Approve/reject actions are available only for
   eligible approval-required decisions.
7. Review findings, risk, build, SBOM, policy, and release data in the
   dashboard for the selected application.

The dashboard uses real backend responses whenever `VITE_API_BASE_URL` is
configured. Its separate sample mode is shown only when the API URL is not
configured; failed API requests remain visible as errors with retry controls.
Missing CVSS, EPSS, or risk values are not replaced with zero.

## Risk and policy behavior

The current deterministic formula is
`Risk Score = CVSS Score × EPSS Probability × 10`, yielding a value from 0 to
100 only when both inputs exist. Missing enrichment remains incomplete rather
than being scored as zero. Classification uses the backend's risk
classification service; scanner severity is retained separately and is not
rewritten by enrichment.

CVSS uses scanner-provided data before optional NVD lookup. EPSS uses FIRST's
batch API. External enrichment requires `EXTERNAL_ENRICHMENT_ENABLED=true`;
NVD credentials, if used, belong in environment configuration, never source
code. Policy results that cannot be evaluated fail closed as `BLOCK`.

## Testing

Run backend tests from `backend/` with `python -m pytest -q`. Run dashboard
checks from `dashboard/sbom-risk-compass-main/` with `bun run test`,
`bunx tsc --noEmit`, and `bun run build`. GitHub Actions also defines a
backend/frontend validation job in addition to the scanner and policy jobs.

## Security limitations

- Tokens are short-lived bearer tokens stored in `sessionStorage`, not
  HttpOnly cookies. A same-origin script injection could access them. Use
  HTTPS in deployment and continue to prevent XSS.
- The account system does not yet include email verification, login
  throttling, password reset, roles, or multi-party approval.
- Legacy database rows with no application owner remain preserved but are not
  visible to newly registered applications. Assigning them requires a
  deliberate, audited data migration; they are not automatically claimed.
- Scanner jobs use the configured test application/image and generate report
  artifacts. They do not prove that a third-party production deployment was
  blocked.
- Network enrichment and OPA/Conftest are optional host dependencies. Their
  unavailable status is surfaced; no fabricated result is substituted.
