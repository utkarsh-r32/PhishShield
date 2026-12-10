# PhishShield

PhishShield is a phishing email analysis application with a web dashboard and a Gmail Workspace add-on. It analyzes email headers and content, scores potential risk indicators, stores investigations in PostgreSQL, and can optionally enrich domain lookups with VirusTotal and URLScan.

> **Important:** Risk scores are indicators to help with investigation, not a guarantee that an email is safe or malicious. Verify suspicious requests through a trusted channel.

## Features

- Analyze `.eml` files and email text from the web dashboard.
- Review sender and reply-to details, authentication headers, URLs, attachments, and risk-scoring factors.
- Save and review investigations in PostgreSQL, and delete them again.
- Sign in to the dashboard; every account only sees its own investigations.
- Connect the Gmail add-on to a PhishShield account and analyze the currently opened message.
- Manage analyst accounts from the admin dashboard (activate, deactivate, change the role).
- Optionally look up domains using VirusTotal and URLScan API keys.
- Download investigation reports from the dashboard.

## Architecture

- **Web app and API:** Node.js 20+, Express, and a React frontend. The interface is written as JSX in
  [`dashboard/app.jsx`](./dashboard/app.jsx) and compiled to [`assets/dashboard.js`](./assets/dashboard.js).
- **Database:** PostgreSQL. The application initializes the schema in `db/schema.sql` at startup when `DATABASE_URL` is configured.
- **Gmail add-on:** Google Apps Script source and manifest in [`gmail-addon/`](./gmail-addon/).
- **Deployment:** Render blueprint in [`render.yaml`](./render.yaml); it provisions a Node web service. The
  database is an **external** PostgreSQL instance (for example Neon) and is configured with the
  `DATABASE_URL` environment variable.

### Branches

The application lives on the **`fullstack`** branch, and `main` holds the same content so that
cloning the default branch gives a working application. Render deploys the `fullstack` branch.

### No third party code at run time

The dashboard loads **nothing** from a CDN. React, ReactDOM, Tailwind, Font Awesome, jsPDF and the
two typefaces are vendored under [`assets/vendor/`](./assets/vendor/) and served by the application
itself. The checksums of those files are recorded in `assets/vendor/SHA256SUMS.txt` and are verified
in CI. The content security policy allows the application's own origin only.

## Requirements

- Node.js 20 or newer and npm.
- PostgreSQL for login, saved investigations, and other database-backed features.
- A Google account and Gmail for installing/testing the Apps Script add-on.

## Run locally

1. Clone the repository:

   ```bash
   git clone https://github.com/utkarsh-r32/PhishShield.git
   cd PhishShield
   ```

2. Install dependencies and create your local environment file:

   ```bash
   npm ci
   cp .env.example .env
   ```

   On Windows PowerShell, use `Copy-Item .env.example .env` instead of `cp` if needed.

3. Edit `.env` and set at least:

   ```dotenv
   PORT=10000
   NODE_ENV=development
   DATABASE_URL=postgresql://<user>:<password>@localhost:5432/phishshield
   JWT_SECRET=<a-long-random-secret>
   ADMIN_EMAIL=admin@example.com
   ADMIN_PASSWORD=<a-strong-password>
   COOKIE_SECURE=false
   ```

   `ADMIN_EMAIL` and `ADMIN_PASSWORD` are used to create the initial administrator on startup if that email does not already exist. Use a unique, strong password. Keep `.env` private; it is ignored by Git. `VIRUSTOTAL_API_KEY` and `URLSCAN_API_KEY` are optional and can be left blank.

   `JWT_SECRET` must be at least 16 characters long. In production a missing secret is fatal; in
   development an ephemeral random one is generated.

4. Start the app:

   ```bash
   npm run dev
   ```

   Open `http://localhost:10000`. For a non-watch process, use `npm start`. The API health endpoint is `http://localhost:10000/health`.

If `DATABASE_URL` is omitted, the server can start in limited mode, but database-backed login and investigation features will not be available.

### Changing the dashboard

```bash
# edit dashboard/app.jsx
npm run build:dashboard     # compiles assets/dashboard.js
npm run check:dashboard     # parses the source and the result, and checks that the result is current
```

`assets/dashboard.js` is committed, so a deployment does not need a build step. CI fails if it is
out of date.

## Deploy to Render

The repository includes a Render Blueprint (`render.yaml`) configured for the `fullstack` branch.

1. In Render, create a new Blueprint deployment and select this repository and the `fullstack` branch.
2. Set `DATABASE_URL` to the connection string of your external PostgreSQL database (Neon, RDS, …),
   plus `ADMIN_EMAIL` and `ADMIN_PASSWORD`. The blueprint generates `JWT_SECRET` and sets the
   production cookie and security options.
3. Optionally configure `VIRUSTOTAL_API_KEY` and `URLSCAN_API_KEY` as Render environment variables.
4. After deployment, check `/health`. A healthy response reports `"status":"HEALTHY"` and
   `"database":"connected"`. When the database cannot be reached, the endpoint answers **503** with
   `"status":"DEGRADED"`.

> The blueprint deliberately does **not** declare a Render PostgreSQL database. Render discontinued
> the free PostgreSQL plan, and a blueprint that tried to attach a free database took the deployment
> down in December 2026. The database is external and is supplied through `DATABASE_URL`.

The web service serves the frontend and API from the same origin. Do not put API keys or database
credentials in frontend code.

A Docker image can be built as well:

```bash
docker build -t phishshield .
docker run -p 3000:3000 --env-file .env phishshield
```

### The static landing page

The project also has a **static** Render service (a plain landing page, no server, no database). Its
publish root must be the **`site/`** directory:

> Render dashboard → the static site → **Settings** → **Publish Path** → `site`

Without that setting the service publishes the **whole repository** as static files, which exposes
the server source, the database schema, the test suite, the add-on source and the audit report to
every visitor. The landing page itself is checked by `node tools/check-static-site.mjs` (no script,
no third party origin, no file outside `site/`), and that check runs in CI.

The application is **not** part of the static service. It runs on the Node service, which is the
only service with an API and a database.

## Gmail add-on setup

The add-on source is in [`gmail-addon/Code.gs`](./gmail-addon/Code.gs), and its Apps Script manifest is [`gmail-addon/appsscript.json`](./gmail-addon/appsscript.json). The configured API base URL currently points to `https://phishshield-app.onrender.com`; update `PHISHSHIELD_API` in `Code.gs` if you use a different backend URL.

1. Deploy PhishShield and create/sign in to an administrator or analyst account.
2. In PhishShield, use the Gmail integration controls to create a connection token. Treat the token like a password; it grants access to analyze emails for that account.
3. Create an Apps Script project. Add the contents of `Code.gs`, and enable **Show `appsscript.json` manifest file** in Project Settings to copy the repository manifest.
4. Save the project. In Apps Script, create a test deployment for the Google Workspace add-on and install it for your Google account.
5. Open Gmail, open a message, launch PhishShield, and enter the connection token when prompted. Analyze the message and review the returned risk level, score, and findings.

The add-on sends the currently opened message to the configured PhishShield backend. Gmail message content is therefore processed by that service and stored as an investigation under the connected account. Revoke the Gmail connection in PhishShield or disconnect the add-on when access is no longer needed. Google may require OAuth consent configuration and verification before distributing the add-on beyond test users.

## API overview

Authenticated web endpoints use the PhishShield session cookie (`phishshield_token`, `httpOnly`,
8 hours). Gmail analysis uses a bearer connection token generated by the authenticated account.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/health` | Service and database health |
| `POST` | `/api/auth/login` | Sign in and create a session |
| `POST` | `/api/auth/logout` | End the current session and invalidate its token |
| `GET` | `/api/auth/me` | Get the current account |
| `GET` | `/api/investigations` | List the current account's investigations |
| `DELETE` | `/api/investigations/:id` | Delete one investigation (owner or administrator) |
| `POST` | `/api/v1/analyze-eml` | Analyze an uploaded `.eml` file (field name `emailFile`) |
| `POST` | `/api/v1/analyze-text` | Analyze submitted email text |
| `POST` | `/api/integrations/gmail/connect` | Create a Gmail connection token |
| `GET` | `/api/integrations/gmail/connections` | List the Gmail connections of the current account |
| `POST` | `/api/integrations/gmail/revoke` | Revoke all Gmail connections for the current account (session cookie) |
| `GET` | `/api/integrations/gmail/status` | Check whether a Gmail connection token is still valid (bearer token) |
| `POST` | `/api/integrations/gmail/disconnect` | Revoke the connection that presents the token (bearer token) |
| `POST` | `/api/v1/analyze-gmail` | Analyze a Gmail message using a bearer connection token |
| `GET` | `/api/intel/domain?domain=...` | Query configured domain threat-intelligence sources |
| `GET` / `POST` | `/api/admin/users` | List or create users (administrator only) |
| `PATCH` | `/api/admin/users/:id` | Activate, deactivate or re-role a user (administrator only) |
| `GET` | `/api/admin/deployment-files` | The deployment files of the running service (administrator only) |

All API routes are rate-limited (`RATE_LIMIT_MAX`, default 120; sign-in uses `AUTH_RATE_LIMIT_MAX`,
default 20). See [`server.js`](./server.js) for request formats and implementation details.

`POST /api/v1/analyze-text` expects the raw RFC 822 message in a **`raw`** property:

```json
{ "raw": "From: ...\r\nSubject: ...\r\n\r\nthe body" }
```

`POST /api/v1/analyze-eml` expects a `multipart/form-data` upload with the file in a field named
**`emailFile`**.

`POST /api/v1/analyze-gmail` accepts either the raw RFC 822 message (`{"raw": "..."}`) or the
individual fields (`{"message": {"from", "to", "cc", "replyTo", "subject", "date", "body"}}`).
The raw message is preferred because it carries the headers and attachments the scorer needs
(Return-Path, Reply-To, Authentication-Results). Field values are sanitised, so a crafted field
cannot inject additional headers.

`GET /api/intel/domain` answers `NOT_CONFIGURED` for a source whose API key is not set. It never
invents a verdict. The keys are trimmed before they are sent, so a value that was pasted with a
trailing newline still works (`lib/api-keys.js`).

## Project files

- `server.js` — Express API, authentication, Gmail integration, and database setup.
- `lib/analysis.js` — Email analysis and scoring library (no database, no HTTP). The **only** scorer.
- `lib/api-keys.js` — Normalisation of the threat intelligence API keys (trimming, empty check).
- `dashboard/app.jsx` — The source of the web interface.
- `assets/dashboard.js` — The compiled interface that is served.
- `assets/vendor/` — The third party libraries and fonts that the interface uses.
- `index.html` — The shell of the web dashboard.
- `db/schema.sql` — PostgreSQL schema.
- `gmail-addon/Code.gs` — Google Apps Script Gmail add-on.
- `gmail-addon/appsscript.json` — Apps Script add-on manifest.
- `render.yaml` — Render web service blueprint.
- `tools/` — The dashboard build, the vendor download and the vendor checksum tools.
- `tests/` — The analysis unit tests, the API integration tests and the dashboard check.
- `.env.example` — Local environment variable template.

## Validation

The GitHub Actions workflow checks the server syntax, parses the dashboard source and the compiled
result, verifies the vendored assets, runs the unit and integration tests against a PostgreSQL
service container, and audits the dependencies on every push to `main` and `fullstack`.

```bash
npm ci
node --check server.js
node tests/check-dashboard.mjs
node tools/check-static-site.mjs
node --test tests/analysis.test.js
node --test tests/api.test.js tests/ratelimit.test.js
```

The integration tests need a PostgreSQL database. They use `DATABASE_URL` (default
`postgresql://postgres:password@localhost:55432/phishshield_test`) and `TEST_PORT` (default 3199).

Two probes check a running deployment and need no secret:

```bash
node tools/probe-production.mjs https://phishshield-app.onrender.com   # the application
node tools/probe-static-site.mjs https://phishshield-site.onrender.com  # the static landing page
```

## Audit

[`AUDIT_REPORT.md`](./AUDIT_REPORT.md) contains the full audit of this project, the findings
register (F-01 … F-25) and the appendices that document every remediation batch with the evidence
that was gathered.

[`OWNER_ACTIONS.md`](./OWNER_ACTIONS.md) lists the steps that are left and that need the owner
of the deployment: the two threat-intelligence keys, the redeploy of the Gmail add-on in Apps
Script, and the sign-in on the live dashboard. The publish path of the static service has been
fixed: the static site is `https://phishshield-site.onrender.com` and publishes `site/` only.
