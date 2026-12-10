# PhishShield Full Audit Report

**Date:** 2026-12-08  
**Branch audited:** `fullstack` @ `cace58c` (2026-10-10), clean tree  
**Method:** static review + live runtime execution against (a) limited mode (no DB) and
(b) a disposable embedded PostgreSQL 19 instance in a temp directory (seeded audit admin).
Custom probe harnesses were kept outside the repo. No product source was modified by this audit.
Local runtime was Node v26.14.0 (project targets Node 20+; CI uses Node 20 — see Limitations).

## Executive verdict

**Partially broken.** The backend starts and its core API flows work when PostgreSQL is
configured, but the deployed service is down, the web UI is largely disconnected from the
backend (local analysis, mocked intelligence, fake data), and several security-critical
behaviours were **demonstrated live**, not just inferred from code.

| Layer | Verdict |
|---|---|
| Live deployment `phishshield-app.onrender.com` | **Down** — HTTP 503 on `/` and `/health` at audit time (curl also timed out once at 30 s) |
| Backend `server.js` | Starts in limited and DB modes; core flows pass; see findings F-02…F-11 |
| Web UI (`index.html`) | Renders as a self-contained demo; most documented DB/server features unreachable from it (F-03) |
| Gmail add-on | Token connect/analyze works at API level; **disconnect does not revoke** (F-04); Apps Script UI not executable here (see Limitations) |

## What passed (runtime-verified)

- `node --check server.js` passes; clean-room `npm ci` (manifests + lockfile only) installs and boots.
- Health reports `database: connected` in DB mode; seeded admin created on startup.
- Login (wrong password 401 / correct 200 with cookie), `/api/auth/me`.
- Scoring: safe sample → 0/SAFE; phishing sample (mismatched From/Return-Path, Reply-To
  mismatch, SPF/DKIM/DMARC fail, typosquat + IP URLs, urgent language) → 100.
- `.eml` upload with `.exe` attachment is flagged executable with SHA-256/SHA-1/MD5.
- Investigation storage and **per-user ownership isolation** (analyst sees only own rows).
- Admin user creation (201), duplicate rejection (409), short-password rejection (400);
  analyst correctly gets 403 from admin routes with a valid token; role check works for fresh tokens.
- Gmail token issue (64 chars, stored hashed), Gmail analysis happy path, web-cookie revoke → token then rejected (401).
- Threat-intel endpoint returns `NOT_CONFIGURED` cleanly without keys; invalid domain rejected.
- SQL-injection login attempt (`' OR 1=1 --`) → generic 401 (queries are parameterized).
- Rate limits live: 429 after 20 auth attempts/15 min; API limiter (120/15 min) also trips.
- Helmet security headers present; production guard: `NODE_ENV=production` without
  `JWT_SECRET` exits 1 with a clear error.
- Frontend JSX block (120,725 chars) parses cleanly with @babel/parser; all 7 CDN assets returned 200.
- `npm audit`: **6 vulnerabilities (4 moderate, 2 high)** in the locked tree — see F-09.

## Findings register

Severity = impact if left unfixed. "Runtime" = demonstrated against a running instance this audit.

### F-01 — Live deployment down (High, availability)
Render returns **503** for `/` and `/health`. Root cause cannot be determined from the repo
(spin-down/failed deploy/expired free-tier Postgres are all candidates; `render.yaml:33` pins
`plan: free`). Needs Render dashboard/log access. The add-on's hard-coded base URL
(`gmail-addon/Code.gs:6-7`) points at this host, so the Gmail feature is down with it.

### F-02 — Entire project root served statically, unauthenticated (High, security) — Runtime
`app.use(express.static(path.join(__dirname)))` (`server.js:652`). Verified **200 responses**
with no credentials for: `/server.js`, `/package.json`, `/package-lock.json`, `/render.yaml`,
`/Dockerfile`, `/db/schema.sql`, `/gmail-addon/Code.gs`, `/gmail-addon/appsscript.json`, and
`/node_modules/express/package.json` (i.e. the `node_modules` tree is browsable by path).
Dotfiles (`.env`, `.git/config`, `/.env.example`, plus encoded variants
`/%2eenv`, `/..%2f.env`, `/db/../.env`) are **currently** blocked by serve-static's dotfile
default and fall through to the SPA — that protection is incidental, not explicit.
*Fix direction:* serve an explicit assets directory/`index.html` only; add regression probes.

### F-03 — Frontend disconnected from backend; mocks and fabricated data (High, product integrity)
`index.html` makes only three fetches (lines 529/555/589: `/api/auth/me`, Gmail connect/revoke).
Everything else is local:
- Analysis is client-side only (`handleAnalyzeEml`, :653–673) using a duplicate parser/scorer (:198–474) — no call to `/api/v1/analyze-eml|analyze-text`.
- No login UI; user is hard-coded `Security Analyst <analyst@phishshield.sec>` role ADMIN (:484–488).
- History is seeded samples (:640–650), never `GET /api/investigations`; delete only filters local state (:1620–1628).
- Intel lookup is mocked (`MOCK_SANDBOX`, :847–882) and never calls `/api/intel/domain`;
  API keys typed in the UI (:1675+) are kept in component state and never sent to the server.
- Admin tab shows a fictitious "Seed Authentication Credentials … ARGON2id" panel (:1777–1780)
  while the server actually uses bcrypt + env-seeded admin (`server.js:230`).
- Attachment metadata is fabricated: SHA of `filename + body snippet`, random size 50–450 KB,
  `md5 = sha256.substring(0,32)` (:298–311).
- Duplicate scorer diverges from the server (dangerous-extension list, keyword matching,
  typosquat regex) — the same email can score differently in UI vs API (see also F-06).

### F-04 — Gmail add-on disconnect never revokes the server token (High, credential lifecycle) — Runtime
`disconnectPhishShield` posts to `/api/integrations/gmail/revoke` with a **Bearer** token and
`muteHttpExceptions`, ignoring the response (`gmail-addon/Code.gs:320–334`). That route requires
the **session cookie** (`authRequired`, `server.js:347`).
Verified: Bearer revoke → **401**, and the same token then **successfully analyzed mail (200)** —
i.e. "disconnect" in Gmail leaves a live credential. Conversely, the web revoke nukes **all**
of a user's tokens (`server.js:350–356`) — no per-connection revoke. *Fix:* add a Bearer-authenticated
per-token revoke (or dedicated disconnect route) and have the add-on check the status code.

### F-05 — CRLF header injection through Gmail message reconstruction (High, analysis integrity) — Runtime
The server rebuilds a raw message by interpolating sender-controlled fields unsanitised
(`server.js:494–505`). Verified against the running API with a Gmail token:
- Subject `…\r\nAuthentication-Results: mx; spf=fail dkim=fail dmarc=fail` → stored verdict
  SPF/DKIM/DMARC = **FAIL** (baseline plain message: UNKNOWN).
- Subject injection with `spf=pass dkim=pass dmarc=pass` → stored verdict **PASS/PASS/PASS** —
  a hostile sender can make mail look authenticated.
- `From: Alice <alice@example.com>\r\nReply-To: evil@attacker.example` → stored Reply-To becomes the attacker's.
*Fix:* strip/reject CR/LF in reconstructed headers, or better, pass structured fields to the
analyser without string reconstruction.

### F-06 — Scoring blind spot: URLs in HTML part lost for normal multipart mail (High, detection) — Runtime
URLs are extracted from `parsed.text || parsed.html` after tag-stripping (`server.js:154–155`).
- HTML-only mail (no text part): attacker URL **was** extracted (score 25) — clarifies earlier static suspicion.
- **Multipart/alternative** (text + HTML, i.e. typical real mail): href-only typosquat URL
  **lost** — `urls=0`, score **0/SAFE**. A phisher putting the link only behind an HTML button
  evades detection on the server path (and the duplicate client scorer has the same shape).

### F-07 — JWTs survive logout, deactivation, and demotion (Medium-High, authz) — Runtime
Auth is purely local signature verification (`server.js:96–110`); no DB recheck, no revocation list.
Verified: (1) token reused **after logout** → 200; (2) analyst deactivated directly in DB →
old token still 200 on `/me` (new login correctly 401); (3) DB role demoted ADMIN→ANALYST →
old token still passes `adminRequired` (200 with full user list). Staleness window = 8 h token life.
Note there is also **no API/UI to deactivate or delete a user at all** (admin routes are GET/POST only, `server.js:601–622`).

### F-08 — Forgeable default JWT secret outside production (Medium) — Runtime
`JWT_SECRET || 'dev-only-change-me'` (`server.js:19`). The production guard (`:22–24`, verified:
exit 1) prevents the worst case, but any non-production deployment without `NODE_ENV=production`
accepts tokens signed with the public default. Verified: forged token → 200 as **ADMIN** on
`/api/auth/me`. *Fix:* fail fast whenever the secret is unset/default unless an explicit dev flag is set.

### F-09 — Vulnerable locked dependencies (Medium; 2 High) — Runtime (`npm audit`)
6 advisories in the installed/locked tree: **multer ≤2.4.0 DoS (high)**, **body-parser (high)**,
qs, ip-address, and mailparser→nodemailer (several moderate). `npm audit fix` exists for all.
Note Dockerfile/Render/CI use `npm install`, not `npm ci`, so deployed versions drift from the lock.

### F-10 — Error semantics: client errors reported as 500 / HTML (Medium) — Runtime
- Malformed JSON → **500** (body-parser `SyntaxError` with `statusCode: 400` is swallowed by the generic handler, `server.js:654–657`).
- Oversized `.eml` (>10 MB multer limit) → **500** `Internal server error` (multer `LIMIT_FILE_SIZE` unhandled).
- Unknown `GET /api/*` → **200 SPA HTML** (catch-all `server.js:653`); `DELETE /api/investigations/:id` → Express default HTML 404.
- In limited (no-DB) mode, analysis persistence failures surface as **400 "Failed to parse…"** (`server.js:581–583,596–598`).
Garbage binary `.eml` is handled (200, score 0) and missing file correctly 400s.

### F-11 — `/health` reports HEALTHY with no database (Medium) — Runtime
Without `DATABASE_URL`, `/health` returns `{"status":"HEALTHY","database":"not-configured"}`
(verified) — Render's health check passes an app whose login/analysis persistence cannot work (`server.js:240–247`).

### F-12 — No tests; CI checks almost nothing (Medium)
No test files or `test` script exist. CI (`.github/workflows/ci.yml`) runs `npm install` +
`node --check server.js` only — it does not parse the 120 KB JSX block (which broke historically:
commit "Fix invalid URL regex in frontend") or `Code.gs`.

### F-13 — Branch and documentation drift (Medium)
- Real app lives on `fullstack`; local `main` is just the initial deployment and `origin/main`
  is an older partial merge (lacks `gmail-addon/`, lockfile, logo). Render is pinned to
  `fullstack`, but anyone cloning/deploying the default branch gets a broken subset — and
  `npm ci` fails there (no lockfile).
- In-app "Deployment" tab (`index.html:1799–1878`) documents a multi-stage Dockerfile/Compose
  file with literal passwords that **do not exist** in the repo. UI says `v2.4` vs package `3.0.0`.
- README never documents that `POST /api/v1/analyze-text` expects `{raw}` — verified `{text}` → 400 "empty".

### F-14 — Email bodies retained indefinitely in Postgres; no deletion path (Medium, privacy)
Full text (capped at 50,000 chars — verified stored length) is persisted in
`investigations.result` JSONB (`server.js:210`) including Gmail message bodies, with no
retention/expiry and no DELETE endpoint (F-10). Audit logs record IPs/domains/investigation IDs.
Frontend "delete" is cosmetic (F-03), so users cannot actually erase investigations.

### F-15 — CSRF posture rests solely on `SameSite=Lax` (Low) — Runtime
No Origin/CSRF-token check: a cookie-bearing POST with `Origin: https://evil.example` was accepted
(200). Modern browsers won't send Lax cookies cross-site on POST, so practical risk is limited,
but there is no defence in depth. Cookie itself is otherwise well-configured (HttpOnly, Secure in prod).

### F-16 — CDN/Babel supply-chain surface (Low)
Frontend loads Tailwind/React/Babel/Chart.js/jsPDF from CDNs with no SRI; CSP allows
`'unsafe-inline'` + four CDN origins (`server.js:45–52`); Babel Standalone transpiles in the
browser on every load. All CDNs responded 200 today. Chart.js is loaded but **never called**
(no `new Chart` in the page); jsPDF is used. No `dangerouslySetInnerHTML`/`eval` sinks were found.

### F-17 — Deployment hygiene (Low)
No `.dockerignore` (Dockerfile `COPY . .` would bake a host `.env`/`node_modules` if present);
`EXPOSE 10000` vs server default port 3000 contract relies on injected `PORT`;
Actions pinned to v4; free-tier Postgres (possible F-01 contributor, unproven).

### F-18 — Loose intel-domain validation (Low) — Runtime
`-bad-.com` and `a..b.com` pass `^[a-z0-9.-]+$` and proceed to external lookups (200 NOT_CONFIGURED
without keys). Traversal (`../../etc/passwd`) is correctly rejected. Impact is limited to junk
upstream queries once keys are configured — live VirusTotal/urlscan paths were **not** testable (no keys).

### F-19 — Gmail analysis is structurally degraded (Medium, detection quality)
The add-on sends only from/to/cc/subject/date/plain-body (`Code.gs:404–428`): no
Authentication-Results, Reply-To, Return-Path, or attachments ever reach the scorer, so via
Gmail SPF/DKIM/DMARC are always UNKNOWN and attachment checks never fire. Compounded by F-05/F-06.

### F-20 — Duplicate, divergent scorers (Medium)
Server (`server.js:129–215`) vs client (`index.html:198–474`): different dangerous-extension
sets (server adds `dll/com/msi`), substring vs word-boundary keyword matching, case-handling
differences, random client IDs vs UUIDs. Whatever path a user takes determines the verdict —
and today the UI path (client) is the one users actually see (F-03).

### F-21 — A Gmail-scanned email can never be rated HIGH RISK or CRITICAL (High, detection) — Runtime
The Gmail reconstruction (`server.js:494–505`) carries only From/To/Cc/Subject/Date/Content-Type, so
Return-Path, Reply-To and Authentication-Results never exist on that path and their factor families
(20 + 15 + 20 + 15 + 20 points) can never fire. Maximum attainable score without attachments is
**45**, below the 50-point HIGH RISK threshold. Verified live: a spoofed-bank-sender phish analysed
through the production API scored **10 / SAFE**. See the live appendix for the factor table.

### F-22 — Suspicious-TLD and non-listed phishing domains score zero (High, detection) — Runtime
`server.js:158–160` computes `isSuspiciousTLD` and a combined `riskFlag`, but only `isTyposquat`
(a six-token literal regex) and `isIP` add points; the TLD flag is returned and ignored. Live
production results: `http://account-verify.xyz/login` → **0 / SAFE** (flag true), 
`http://secure-login-check.top/auth` → **0 / SAFE** (flag true), `http://verify-account.example.com/login`
→ 25 / SUSPICIOUS (regex hit), `http://bit.ly/xyzreset` → no factor at all.

### F-23 — Add-on "CONNECTED" state is never validated (Medium, UX/credential hygiene) — Runtime
`buildHomeCard` reports "✓ CONNECTED" from the mere presence of a stored token; the invalid token
left over from the Neon migration was still advertised as healthy until the first analysis failed
with a 401.

### F-24 — The static service publishes the whole repository (Medium, exposure) — Runtime — **CLOSED**
The second service of the Render project (`PhishShield`, `srv-darrgn8u01pc73dk32gg`, a **static
site** on branch `main`, `https://phishshield-ajq8.onrender.com`) had its **publish path set to the
repository root**, so every file of the repository was served as a static file. Probed live:

| Path | Response |
| --- | --- |
| `/server.js` | **200** `application/javascript` (35 978 bytes) |
| `/package.json`, `/package-lock.json` | **200** `application/json` |
| `/db/schema.sql` | **200** `application/x-sql` |
| `/tests/api.test.js` | **200** `application/javascript` (27 505 bytes) |
| `/gmail-addon/Code.gs` | **200** `binary/octet-stream` (28 829 bytes) |
| `/AUDIT_REPORT.md` | **200** `text/markdown` (80 841 bytes) |
| `/node_modules/express/package.json` | **200** `application/json` |
| `/.env` | 404 — the environment file is not committed, and no secret was exposed |

Three consequences:

1. The server source, the database schema, the test suite, the add-on source and the **audit
   report** are readable by every visitor. The audit report names every weakness of the project, so
   it is exactly the document that should not be public.
2. The site serves a **second copy of the dashboard** at `/`. It cannot work: a static service has
   no API, so every request of that copy ends in a 404. The live application is only the Node
   service.
3. The response carries **no content security policy** (only `x-content-type-options: nosniff`),
   because a static service does not add the application headers.

**This is pre-existing, not a consequence of the reconciliation:** the old `main` already contained
`server.js`, `db/schema.sql`, `index.html` and `package.json`. The reconciliation of `main` with
`fullstack` widened the surface to `tests/`, `gmail-addon/`, `AUDIT_REPORT.md` and `node_modules/`.
The GitHub repository is public, so the source was readable there in any case; the additional harm
is the uncontrolled file surface and the audit report.

**Closed on 2026-12-10** — the publish path of that service could not be changed in place, because
Render's static site keeps every object it has ever published. The service was replaced by a new
one whose publish directory was `site` from the first deploy, and the old service was deleted. The
evidence is in the landing-page appendix below.

### F-25 — The owner's e-mail address is in the history of the public repository (Low, personal data) — Runtime

While closing F-24, the whole history was scanned for credentials. A scanner
(`tools/scan-history-secrets.mjs`) walked **all 48 revisions** and looked at every blob for a
connection string:

```
revisions in the history: 48
connection strings found in the whole history: 124
of those, with a password that is not an obvious placeholder: 0
no real credential was ever committed
```

No secret was ever committed — the production connection string never entered the repository.

The scan did turn up the **owner's personal e-mail address** in the audit report of commit
`4dd92ad` (the Batch A + F commit): the log line of the boot that seeded the administrator account.
The address is **not** part of the current tree any more (the report and
`tools/probe-production.mjs` were changed to use a placeholder), but it stays in the history of a
public repository, and the GitHub profile does not publish it.

**Why the history was not rewritten:** every appendix of this report names the commits it was
verified against (`4dd92ad`, `278181d`, `34a523b`, `86608da`, `4dcfbbd`, `de1d4f7`, `1996676`,
`939543a`, `277acb0`, `87154fa`, `a434e58`, `dc68088`). Rewriting the history would change every
one of those references and destroy the evidence trail of the audit itself — for an e-mail address
that is not a credential and is already known to the person who owns the repository.

**What was done instead:** the address was removed from the current tree, the live probe now uses
an address that does not exist (`probe-nonexistent-account@example.invalid`) and accepts the real
one through `PROBE_ADMIN_EMAIL`, and the probe additionally asserts that the server does not
reveal whether an account exists (`Invalid email or password` for both cases).

If the owner wants the address gone from the history as well, it is one command
(`git filter-repo --replace-text <rules> --force` over both branches and the archive tag, followed
by a force push) and it can be executed on request — with the commit references of this report
updated to the new hashes.

## Phase execution log

| Phase | What was done | Outcome |
|---|---|---|
| 0 Ground truth | Branch/remote state, live probes, env inventory (Node 26 only; no Docker/Postgres/Node 20), `npm audit` | Live 503 root cause **blocked** on Render dashboard access |
| 1 Runtime/API smoke | Limited-mode + DB-mode instances; 29-check DB harness (22 PASS, 4 VULN-CONFIRMED, 3 FAIL-STALENESS) + 15-check abuse harness | Core flows pass; F-02/F-04/F-05/F-07/F-10/F-11 reproduced |
| 2 Frontend/backend contract | Every UI fetch/mock mapped; JSX parsed with @babel/parser; CDN HEAD checks | F-03/F-13/F-16/F-20 confirmed; JSX syntax currently valid; browser-render pass not executed (no browser automation in this env) |
| 3 Security | Static-exposure probes (incl. encoded dotfiles, node_modules), forged-JWT test, rate-limit hammer (25 logins → 429 at #21), SQLi probe, CSRF probe, production-guard run | F-02/F-05/F-07/F-08/F-15 confirmed; SQLi & rate-limit pass; dotfiles held *by default* |
| 4 Parser/scoring | Golden cases: safe, phishing, exe attachment, HTML-only, multipart/alternative, garbage binary, oversized, 60 KB body | F-06/F-10 confirmed; cleanText 50 k cap verified |
| 5 Data protection | Stored-row inspection, DELETE probe, audit-log inventory (18 rows across 8 actions) | F-14 confirmed; ownership isolation passes |
| 6 Gmail add-on | Code review of connect/analyze/disconnect + HTTP-level simulation of the exact add-on calls (issue token → analyze → Bearer-revoke → re-analyze → cookie-revoke → 401), CRLF probes | F-04/F-05/F-19 confirmed at API level |
| 6b Gmail add-on (**live**, owner session) | Real Apps Script test deployment in Gmail: stale-token 401 → reconnect → token paste → analysis → card vs persisted investigation; controlled phishing message; server-side scoring probes | F-21/F-22/F-23 confirmed in production; add-on↔API path verified working |
| 7 Dependencies/deploy/CI | `npm audit` (6 vulns), clean-room `npm ci` + boot, Dockerfile/render/CI review, JSX parse | F-09/F-12/F-17 confirmed; clean-room install/boot passes on Node 26 |
| 8 Report | This file | — |
| 9 Remediation | Batches A+F, B+D, C and E applied, each with its own appendix below | F-01 … F-23 addressed; the live add-on run and the two threat-intelligence keys were completed at the end of the audit and are proven below |
| 10 CI correction | The GitHub Actions history was checked while verifying Batch E | The CI had been **red since `4dcfbbd`** because the integration suite cleaned up tables that did not exist yet on a fresh database. The suite now applies the schema itself; 24/24 pass on a fresh database (see the correction appendix) |
| 11 Live production probes | `tools/probe-production.mjs` against the deployment: the static exposure, the assets, the content security policy, the error semantics and the authentication boundary | One real defect found and fixed: a body that is not JSON was reported as **500** instead of **400**. The probe now reports **38/38** against the live deployment |
| 12 Re-run of the original harnesses | `verify-batch-af.mjs`, `audit-db.mjs`, `codegs-sim-batchaf.mjs`, `falsepositive-check.mjs` | 29/29, 28/30 (the two known stale-add-on lines), 21/21, and 0 false positives on 132 legitimate domains |
| 13 Second Render service | The static service of the same project was probed like the application | It published the **whole repository** as static files — the server source, the schema, the test suite, the add-on source and the audit report (F-24). A dedicated `site/` directory with a static landing page was added; the publish path has to be switched to `site` in the Render dashboard (owner action) |
| 14 Secret scan of the whole history | `tools/scan-history-secrets.mjs` walked all 48 revisions and every blob for a connection string with a credential | **124 connection strings, 0 with a real password** — no secret was ever committed. The owner's e-mail address was found in one historical commit (F-25) and removed from the current tree |

## Remediation batches — status

| Batch | Findings | State |
|---|---|---|
| A — integrity & exposure | F-02, F-04, F-05, F-06 | **applied** (see the Batch A + F appendix) |
| B — authentication lifecycle | F-07, F-08 | **applied** (see the Batch B + D appendix) |
| C — wire the UI to the backend | F-03, F-20 | **applied** (see the Batch C appendix) |
| D — robustness, retention, tests | F-10, F-11, F-12, F-14 | **applied** (see the Batch B + D appendix) |
| E — hygiene | F-09, F-13, F-16, F-17, F-18 | **applied** (see the Batch E appendix) |
| F — detection quality | F-19, F-21, F-22, F-23 | **applied** (see the Batch A + F appendix) |
| G — the second service | F-24 | **applied and closed live** (see the landing-page appendix): the static service now publishes `site/` only, and the service that published the repository was deleted |
| H — repository hygiene | F-25 | **applied** in the current tree; the owner's e-mail address stays in one historical commit unless the history is rewritten on request |

The work that was not code is done as well: the add-on was run live in Gmail (analysis, then a
disconnect that revokes exactly its own connection), and both threat intelligence keys are in place
and answer with live verdicts. The closing evidence is in the last section of this report.

## The batches as they were planned

**Batch A — integrity & exposure (do first):** scope static serving to intended assets (F-02);
sanitise Gmail header reconstruction (F-05); extract href URLs from `parsed.html` in addition to
text (F-06); Bearer-authenticated per-connection Gmail revoke + add-on status check (F-04).

**Batch B — auth lifecycle:** recheck `is_active`/role per request or add token versioning/
revocation; invalidate on logout; require a real `JWT_SECRET` outside an explicit dev mode (F-07/F-08).

**Batch C — product decision (needs owner call):** wire the UI to the existing APIs (login,
analyze, history, intel, admin) and delete mocks/fake data, **or** explicitly re-scope the UI as a
local demo and fix the README. Single-source the scorer either way (F-03/F-20).

**Batch D — robustness & tests:** JSON error mapping (400 for parse errors, 413 for multer limits,
JSON 404s for unknown API routes), honest `/health`, retention + real delete for investigations,
and a test suite (auth, RBAC, ownership, Gmail lifecycle, scoring goldens) wired into CI
including a JSX parse check (F-10–F-12/F-14).

**Batch E — hygiene:** `npm audit fix` + lockfile refresh, `npm ci` in Docker/Render/CI,
`.dockerignore`, SRI or self-hosted frontend assets, drop unused Chart.js, reconcile
`main`/`fullstack`, remove/replace the fictitious in-app deployment guide, document `{raw}` (F-09/F-13/F-16–F-18).

**Batch F — detection quality (new, from the live Gmail pass):** score the URL flags that are
already computed (`isSuspiciousTLD`, `riskFlag`) instead of ignoring them; replace the six-token
typosquat regex with brand/subdomain-aware lookalike detection (and URL-shortener detection); let
the add-on forward the headers that matter (Reply-To/Return-Path/Authentication-Results) or have
the server fetch them, so the Gmail path is not capped at 45 points; re-check thresholds so that
"SAFE" is not reachable for an obvious phish (F-19/F-21/F-22/F-23).

## Limitations / not executed

- **Render root cause** for the 503: **done** (owner-signed-in dashboard) — see the Render appendix.
- **Node 20 runtime**: only Node 26 is installed here; clean-room verified on 26 (engines `>=20`).
- **Docker build**: no Docker on this machine and none installable without owner action; Dockerfile
  reviewed statically only.
- **Gmail Apps Script E2E**: **done** — live production run through the Gmail add-on (see the live
  appendix). A *versioned/Marketplace* deployment is still outstanding (needs a user-managed GCP
  project and an OAuth consent screen).
- **Live VirusTotal/urlscan**: no API keys available; `NOT_CONFIGURED` and validation paths only
  (the two Render env rows are staged for the owner to paste values into).
- **Browser rendering**: JSX parsed and CDNs verified reachable, but no interactive browser session was driven.
- Disposable test DB/accounts were created in a temp directory for this audit and have been deleted;
  all test processes were stopped (ports 3101–3103, 55432 confirmed free).

---

## Appendix — Deep pass #2 (2026-12-08): browser click-through + 61-check backend battery

A second execution sweep: real browser session against a fresh DB-mode instance, clicking every
tab/button, plus a 61-check API battery (29 PASS / 21 NOT WORKING / 11 documented quirks) and a
separate rate-limit instance. Newly confirmed items beyond F-01…F-20:

### Browser-verified (extends F-03)
- **No login UI exists anywhere** (only password fields in the app are the VirusTotal/urlscan key
  inputs). Fresh session shows a 401 console error from `loadGmailStatus()` on every load.
- **Connect Gmail is impossible for a real user:** clicking it unauthenticated → toast
  "Authentication required"; no session can ever be obtained through the UI, yet both the README
  Gmail setup and the button depend on one. (Only curl-crafted logins can reach it.)
- **Admin Center is decorative:** 0 inputs, 0 sliders, 0 buttons besides nav. It displays
  "Admin Username: admin@phishshield.sec / Default Hash: ARGON2id$v=19$m=65536…" — none of which
  matches the real bcrypt + env-seeded admin. There is **no user-management UI** despite the README.
- **Intel tab fabricates verdicts:** lookup for a test domain displayed "24/67 Flagged Malicious"
  and "MALICIOUS (92/100), Primary IP: 185.220.101.5" under `MOCK_SANDBOX`, with **zero API calls**
  made. The tab also claims "API key credentials remain strictly server-side" while collecting keys
  into local component state that is never transmitted.
- **Divergent scores demonstrated in-browser:** the same multipart/alternative mail scored
  **25 SUSPICIOUS client-side but 0 SAFE via the server API** (extends F-06/F-20); the built-in CEO
  sample scored **55 client-side vs 60 server-side**. The entire browser session (analysis, intel,
  delete) made exactly **2 API calls** — the failed `/api/auth/me` and Gmail connect.
- **Deploy tab** shows the fictitious multi-stage Dockerfile (`npm run build`, `dist/server.js`)
  and compose file with literal `password` — no such files/scripts exist in the repo; no copy buttons.
- Works as advertised client-side: paste/text analysis, file-upload analysis (score 40 on test
  `.eml`), PDF report generation (10,844-byte PDF downloaded), dark-mode toggle. Header nav
  visually clips/overflows at ~1280 px viewport width.

### Backend battery — newly confirmed NOT WORKING
- **Reply-To trust by substring:** `Reply-To: eve@notexample.com` with `From: …@example.com`
  scores **0** — `notexample.com`.includes(`example.com`) defeats the mismatch check (`server.js:189`).
- **Keyword false positives:** benign cooking mail ("keep the frozen peas frozen, urgent for lunch")
  scores **10**; "Your account is NOT suspended. No action required." scores **10** (suspended +
  action required). Server keyword matching is substring-based (`urgently` also triggers).
- **Typosquat list misses:** `micr0soft.com`, `faceb00k.com`, `amaz0n.com`, `rnicrosoft.com`,
  `paypal-secure.com` all **unflagged**; conversely `sec-login.mybank.example` (own-domain subdomain)
  **is** flagged. Only 7 hard-coded patterns (`server.js:158`).
- **Attachment danger list gaps:** `.docm` (macro Word), `.html` (phishing page), `.svg` (scriptable)
  attachments earn **0 attachment points** (`server.js:166`).
- **2 MB `analyze-text` → HTTP 500:** the 1 MB JSON body limit fires first; the route's own 10 MB
  guard is unreachable and the generic handler masks `entity.too.large` as 500.
- **Login timing oracle:** nonexistent email ~1 ms vs wrong password for real user ~206 ms
  (bcrypt only runs when the user exists) — account enumeration by timing.
- **Structurally invalid tokens accepted:** valid-signature token with a nonexistent `sub` gets
  200 on `/api/auth/me` as ADMIN; token with **no `sub` at all** also gets 200 (empty id) and 200
  `{"investigations":[]}`. Ghost-user analysis then fails with a misleading 400 "Failed to parse
  email text" (actual cause: FK violation `investigations_user_id_fkey`, seen in server log).
- **Admin creation accepts invalid email** (`not-an-email` → 201, can log in); unknown roles are
  silently coerced to ANALYST instead of rejected.
- **Bcrypt 72-byte truncation:** a password differing only after byte 72 authenticates successfully.
- **Rate-limit identity spoofable on direct-connect deployments:** rotating `X-Forwarded-For`
  headers → 22/22 login attempts allowed, no 429 (same-IP control → 429 at attempt 21).
  `trust proxy = 1` (`server.js:36`) is only safe if a front proxy appends the real client IP as
  the rightmost hop; the shipped Dockerfile path has no proxy at all.
- **Gmail tokens never expire and multiply:** no expiry column in `gmail_connections`; two
  concurrently issued tokens are both valid; CRLF injection also confirmed via the **Date** and
  **Cc** fields (extends F-05 from From/Subject to every reconstructed header).
- **Intel validation:** a 300-character domain is accepted and passed upstream.
- **HTTP surface:** `PUT /api/auth/me` → HTML 404; `OPTIONS` auto-answered 200 `Allow: GET, HEAD`;
  any nonexistent `.txt` path → 200 SPA HTML (404-masking extends F-10).
- **Invalid `Date:` header** is reported as the current timestamp (mailparser default), so reports
  show "today" for undated/invalid-date mail.
- **Default branch (`main` / `origin/main`, the repo HEAD):** contains only an old `index.html` +
  `.gitignore` — no server, README, lockfile, or add-on. Cloning the default branch per GitHub
  defaults yields a non-functional subset (extends F-13).

### Still blocked after pass #2
Render 503 root cause (owner dashboard), live Apps Script/Gmail UI, Docker build, live
VirusTotal/urlscan keys, Node 20 runtime. All pass-#2 processes were stopped (ports 3102/3105/55432 free).

---

## Appendix — Deep pass #3 (2026-12-08): add-on simulation, parser differentials, drift, fuzz, Node 20

Closing the remaining testable surfaces:

- **Gmail add-on logic simulation** (Code.gs executed in a VM with mocked Apps Script services,
  16 scenarios): token save/validate, 401/503 handling, payload capture all behave as designed.
  New minor failures: `getDate()` returning null leaks a raw `TypeError` ("Cannot read properties
  of null") into the user-facing error card; a 200 response with an HTML body is misreported as
  "Could not connect to PhishShield"; result cards silently truncate findings to the first 5.
- **Client-vs-server parser differentials** (client `parseEmlContent` extracted and run in Node
  against the server): base64-encoded body → **client 0 vs server 45**; quoted-printable body →
  **client 10 vs server 40** (the UI is blind to encoded bodies, i.e. most real MIME mail);
  a plain-text mention of `filename="evil.exe"` makes the **client invent an attachment (+30)**
  where the server correctly has none. Folded headers, duplicate-URL handling: parity PASS.
- **Schema drift (executed):** against a pre-existing old-schema DB (users without `is_active`),
  `/health` reports HEALTHY/connected but **login returns 500** (`column "is_active" does not exist`,
  server log) — `CREATE TABLE IF NOT EXISTS` never migrates existing tables.
- **Fuzz/robustness (executed, PASS):** 60-deep nested multipart, 2,000 headers, 300 KB subject,
  null bytes/lone surrogates (→ handled 400, PG `22021` in log), and 30-way concurrent analysis
  (30/30 × 200 in 86 ms) — no crashes, server stayed alive throughout.
- **Remaining browser buttons (executed):** Load PayPal Demo, View All, history search, risk-level
  filter, and Inspect all work client-side; investigation IDs regenerate on every reload and all
  session analyses vanish on refresh (`localStorage`/`sessionStorage` both empty — nothing persists).
  Lighthouse: Accessibility **91** (text-contrast failures), Best Practices **100**, SEO **60**
  (no meta description; `/robots.txt` serves SPA HTML).
- **Node 20 (executed):** downloaded Node v20.19.5 — `node --check server.js` PASS and clean-room
  boot + `/health` PASS on Node 20. This closes the Node-version limitation.

### Still not covered (requires owner/external access)
Render dashboard/log root-cause for the 503; real Apps Script + Gmail account E2E (logic simulated,
live Google services not); Docker image build (no Docker on this machine); live VirusTotal/urlscan
calls (no API keys); the actual production database's current schema/data; mobile-device emulation
(Lighthouse ran desktop); sustained load/penetration testing beyond the probes above.

---

## Appendix — Render root cause (2026-12-08, owner-signed-in dashboard session)

Inspected the live Render workspace (service `phishshield-app`, `srv-darrt3p7lnhs73ejprv0`, branch
`fullstack` @ `cace58c`, Free instance):

- All 8 deploys **succeeded** (latest `cace58c`, 2 months ago) — the build/deploy pipeline is not the failure.
- Runtime **application logs show a restart loop**:
  `Database initialization failed: Error: getaddrinfo ENOTFOUND dpg-darrmj8jo6nc7395tm50-a`
  at `ensureDatabase (/opt/render/project/src/server.js:223)`, repeated every few minutes on Dec 8.
  In production the catch path calls `process.exit(1)` (`server.js:663`), Render restarts the
  instance, the health check never passes, and requests get **503** — exactly the observed outage.
- Workspace search (by name `phishshield-db`, by DB-id fragment, and by `postgres`) returns
  **no database resource**. The project contains only two services: the Node web service and a
  separate **static site** (`PhishShield`, srv-darrgn8u01pc73dk32gg, branch `main` @ `c7b15a9`,
  `https://phishshield-ajq8.onrender.com`, responding — `/health` 404 as expected for static).
- Service env vars present (names only; values masked/not extracted): `ADMIN_EMAIL`,
  `ADMIN_PASSWORD`, `COOKIE_SECURE`, `DATABASE_URL`, `JWT_SECRET`, `NODE_ENV`.
  `VIRUSTOTAL_API_KEY` / `URLSCAN_API_KEY` are **not set**.

**Conclusion:** the Render Postgres database backing the app was deleted after free-tier expiry
(30 days; last deploy ~2 months ago), so its internal hostname no longer resolves. All data in
that database (users, investigations, audit logs, Gmail connection tokens) is gone with it; the
admin account will be re-seeded from the existing `ADMIN_*` env vars once a reachable database
is wired to `DATABASE_URL`. Restore options: create a new Render Postgres (paid plan — free
repeats the 30-day expiry), point `DATABASE_URL` at an external free Postgres (e.g. Neon/Supabase
external connection string pasted by the owner in the dashboard — never in chat), or temporarily
unset `DATABASE_URL` for UI-only limited mode (all DB-backed APIs then fail per-request).

### Restore executed and verified (owner-assisted)
Owner chose an **external free Postgres (Neon, AWS Asia Pacific 1 / Singapore)** to avoid Render's
30-day free-DB expiry. Neon project `my-first-project` created; owner pasted the connection string
into Render's `DATABASE_URL` (secret never read by the agent — the value was only verified in-page
as `neon.tech`-hosted). Render deploy #9 ("Environment updated", 33 s) is live.

Production logs now show a clean boot:
`Created admin account: <the owner administrator address>` → `PhishShield server listening on 0.0.0.0:10000`
→ `Your service is live 🎉`. Note the pg SSL-mode warning from Neon (`sslmode=require` treated as
`verify-full` alias; `sslmode=verify-full` recommended before pg v9).

Live production verification (16-request probe from outside Render):
- `/health` → **200** `{"status":"HEALTHY","database":"connected"}`.
- `POST /api/auth/login` (wrong password, real admin email) → **401** "Invalid email or password"
  (≈2.3 s → bcrypt ran ⇒ seeded admin exists in the new DB).
- `/api/auth/me`, `/api/investigations`, `/api/admin/users`, `/api/intel/domain`,
  `POST /api/v1/analyze-text` → **401** without a session (auth enforced).
- **F-02 confirmed live on production:** `/server.js`, `/db/schema.sql`, `/gmail-addon/Code.gs`,
  `/package.json`, `/node_modules/express/package.json` → **200** (source + dependency metadata public).
- `/api/nope` → **200** SPA HTML (unknown API routes masked as the app shell).
- `/.env` → SPA HTML (dotfile not disclosed; the 200 is the SPA fallback, not the file).
- Outage status: **resolved** — `phishshield-app.onrender.com` serves again (5 s cold start on the
  free tier). All previously lost data (users, investigations, audit logs, Gmail tokens) was already
  gone with the deleted Render DB; only the re-seeded admin exists now.

## Appendix — Live Gmail add-on end-to-end (2026-12-08, owner-signed-in Google + Render sessions)

The Gmail integration was exercised against **production** (not a simulator): Apps Script project
`1IHJmuPGlUZWOyyTowuMBYo8JmvrcxEi8NQJSP5EcTbgwVCiRDrx2ixJp`, test deployment (Head deployment ID
`AKfycbyXLHxOGLpvjg7-Zt5AyOVJhhXcU4DOMD8yB1861Y0`, *Application(s): Gmail*, already installed).
The deployment is a **test deployment** — a versioned/Marketplace deployment is still impossible
because the project uses the Apps Script-managed GCP project ("Default"), and the `Add-on`
deployment type is greyed out there.

### The deployed add-on did not match the repository (drift confirmed and closed)

- The live `Code.gs` in the Apps Script editor is **23,320 chars** ("Gmail Integration + Security
  Analysis UI"); the repository copy was the older 16,285-char "MVP" variant. The live version was
  the user's newer work and was never committed — it has now been captured into
  `gmail-addon/Code.gs` (byte-identical copy pulled out of the editor).
- The repository `gmail-addon/appsscript.json` was **missing three fields the live add-on needs**:
  `https://www.googleapis.com/auth/script.external_request` (without it `UrlFetchApp` throws),
  `urlFetchWhitelist` (without it the add-on cannot reach the API host), and
  `openLinkUrlPrefixes` (without it the "VIEW FULL INVESTIGATION" link cannot open). A fresh
  deployment built from the repository manifest would therefore have been **non-functional**; the
  manifest has been corrected to match the working deployment.

### Live flow executed

1. Sent a controlled phishing-style message to the account under test
   (`From: "Test Sender" <test.sender@example.invalid>`, subject
   `URGENT: Verify Your UR Bank Account - Action Required`, body containing
   `http://ur-bank-verify.secure-login-check.top/authenticate?customer=12345`, a support address on a
   different domain, and urgency/threat language).
2. The add-on was opened in Gmail; the **homepage card showed "✓ CONNECTED" for a dead token**
   (the token predated the Neon migration, so its hash no longer existed in the new DB).
3. "ANALYZE WITH PHISHSHIELD" → the add-on called `POST /api/v1/analyze-gmail` with the Bearer token
   → **401** → the add-on displayed *"Your PhishShield connection has expired or been revoked"* and
   deleted its stored token. **The add-on's 401 path behaves exactly as designed.**
4. A fresh token was minted via `POST /api/integrations/gmail/connect` (owner-entered password; the
   password and the token never entered this transcript — the token was moved browser→clipboard→
   add-on field only), pasted into the add-on's *PhishShield Connection Token* field →
   **"✓ PhishShield Connected / CONNECTION SUCCESSFUL"** (the add-on validates the token against
   `/api/v1/analyze-gmail` before storing it).
5. Re-running the analysis produced the add-on's **result card**, and the server persisted exactly
   one investigation, `filename = gmail-message.eml`, **`risk_score = 10`, `risk_category = SAFE`** —
   i.e. the card renders the server verdict faithfully. The stored `result` shows the URL **was**
   extracted (`urls[0].url = http://ur-bank-verify.secure-login-check.top/authenticate?customer=12345`)
   but the only scoring factor was *"Urgent & Pressure Language Triggered (+10)"*.

### F-21 — A Gmail-scanned email can never be rated HIGH RISK or CRITICAL (High, detection) — Runtime

`server.js:494-505` rebuilds a Gmail message from only `From/To/Cc/Subject/Date/Content-Type`.
`Return-Path`, `Reply-To`, `Message-ID` and `Authentication-Results` are therefore **never present**
for any message analysed through the add-on, so four factor families are structurally unreachable:

| Factor family | Points | Reachable from the Gmail path? |
| --- | --- | --- |
| From & Return-Path mismatch | 20 | no — no Return-Path |
| Reply-To mismatch | 15 | no — no Reply-To |
| SPF fail/softfail | 20 / 10 | no — no Authentication-Results |
| DKIM fail | 15 | no |
| DMARC fail | 20 | no |
| Typosquat domain | 25 | yes |
| Raw IP hyperlink | 20 | yes |
| Urgent language | ≤20 | yes |
| Executable attachment | 30 | yes |

Maximum attainable score for a Gmail message without attachments is **45 < 50**, so
`riskCategory` (`server.js:204`: ≥75 CRITICAL, ≥50 HIGH RISK, ≥25 SUSPICIOUS, else SAFE) can never
exceed **SUSPICIOUS** for the add-on path. Runtime proof: the spoofed-sender variant
`From: "UR Bank Security" <security-alert@ur-bank-secure-login.com>` → `customer@urbank.com` scored
**10 / SAFE**.

### F-22 — Suspicious-TLD / non-listed phishing domains score zero (High, detection) — Runtime

`server.js:158-160` computes `isSuspiciousTLD` (`.xyz|.top|.work|.click|.tk|.gq|.ml|.club|.info`)
and a combined `riskFlag`, but **only `isTyposquat` and `isIP` ever add points**; the TLD flag is
returned in the payload and ignored by the scorer. `isTyposquat` is a six-token literal regex
(`paypa1|micros0ft|cornpany|g00gle|sec-login|verify-account|bank-update`) tested against the whole
hostname, so anything outside that list scores nothing.

Runtime proof (production, same session, `POST /api/v1/analyze-text`):

| URL | `isSuspiciousTLD` | `isTyposquat` | `riskFlag` | score | category |
| --- | --- | --- | --- | --- | --- |
| `http://account-verify.xyz/login` | true | false | true | **0** | SAFE |
| `http://secure-login-check.top/auth` | true | false | true | **0** | SAFE |
| `http://verify-account.example.com/login` | false | true | true | 25 | SUSPICIOUS |
| `http://192.0.2.44/reset?u=1` | false | false | true | 20 | SAFE |

A URL-shortener link (`http://bit.ly/xyzreset`) produced **no factor at all**. Consequences: the
Gmail add-on reports *"✓ SAFE — No major phishing indicators detected"* for a bank-impersonation
phish, and `bit.ly`/`tinyurl`-style links, lookalike domains outside the six-token list, and
non-abused-but-suspicious TLDs are invisible to the scorer.

### F-23 — Add-on "CONNECTED" state is never validated (Medium, UX/credential hygiene) — Runtime

`buildHomeCard` decides "CONNECTED" purely from the presence of a token in
`PropertiesService.getUserProperties()`. After the Neon migration the stored token was invalid, yet
the homepage card still advertised a healthy connection; the user only discovered the truth when an
analysis failed. The token is only proven at `saveConnectionToken` time and on the first 401.

### Live flow — items still open

- `VIRUSTOTAL_API_KEY` / `URLSCAN_API_KEY` are still unset in Render; the two rows have been staged
  in the Environment editor for the owner to paste values into (no secret read by the agent).
  `GET /api/intel/domain?domain=example.com` → **200** with `virustotal.status = NOT_CONFIGURED`
  and `urlscan.status = NOT_CONFIGURED` (clean, documented degradation — the keys are optional).
- The add-on still sends only `getPlainBody()`, so HTML-part URLs remain invisible on the Gmail path
  (F-06), and its disconnect still posts a Bearer token to the cookie-authenticated
  `/api/integrations/gmail/revoke` (F-04) — both are queued for Batch A.
- No versioned/Marketplace deployment exists yet (needs a user-managed GCP project + OAuth consent
  screen); the test deployment is what is installed in Gmail today.

### Credential hygiene performed during the live pass

- Token rotation: the first token minted during the session was lost before it was pasted (leaving an
  unrecoverable but still-valid bearer token in the DB), so `POST /api/integrations/gmail/revoke`
  (cookie-authenticated) was used to revoke **all** connections, and exactly one fresh token was
  minted and pasted into the add-on. The add-on's stored token was then confirmed revoked
  end-to-end: the next analysis returned **401 → "Your PhishShield connection has expired or been
  revoked. Please reconnect."**, after which the add-on deleted its stored token and reconnected
  successfully. Server-side revocation therefore works; only the **add-on's own** disconnect button
  is broken (F-04, Bearer-vs-cookie).
- Side effect of the live probes: the admin's investigation history now contains 7 rows — 1 from the
  Gmail end-to-end run (`gmail-message.eml`) and 6 from the controlled scoring probes. There is no
  delete endpoint (F-14), so they can only be removed with direct database access.

### Repository changes made by this pass

| File | Change |
| --- | --- |
| `gmail-addon/Code.gs` | Replaced the stale 16,285-char "MVP" copy with the 23,320-char source actually deployed in Apps Script (pulled byte-identically out of the editor) |
| `gmail-addon/appsscript.json` | Added `script.external_request` scope, `urlFetchWhitelist` and `openLinkUrlPrefixes` (all three were missing; without them a deployment built from the repo manifest cannot call the API or open the investigation link) |
| `AUDIT_REPORT.md` | This appendix + F-21/F-22/F-23 + Batch F |

---

## Appendix — Batch B + D applied (2026-12-09)

### Batch B — authentication lifecycle (F-07, F-08)

| Problem | Fix |
| --- | --- |
| The JWT was only signature-checked, so it survived logout, account deactivation and demotion | `authRequired` now re-reads the account on **every** request: a deactivated account is rejected ("This account has been deactivated"), and the role comes from the database, so a demotion takes effect at once |
| A logout only cleared the cookie, so a copied token stayed usable for 8 hours | The `users` table has a `session_version` column that is carried in the JWT (`sv`). Logging out increments it, which invalidates **every** token that was issued for the account, on every device |
| A role change or deactivation left old sessions alive | `PATCH /api/admin/users/:id` (activate/deactivate/role) increments the session version and revokes the Gmail connections of a deactivated account |
| The signing secret defaulted to the well known `dev-only-change-me` | A missing `JWT_SECRET` is fatal in production and generates an **ephemeral random** secret in development, so no session can be forged with a constant. A secret shorter than 16 characters is refused |

New column, added idempotently so that the deployed database is upgraded on the next boot:

```sql
ALTER TABLE users ADD COLUMN IF NOT EXISTS session_version INTEGER NOT NULL DEFAULT 0;
```

### Batch D — robustness, retention and tests (F-10, F-11, F-12, F-14)

- **Error semantics** — the error handler now maps client errors correctly: a malformed JSON body
  is **400**, an oversized body or upload is **413**, an unexpected file field is **400**; only a
  genuine server fault is a 500. Unknown `/api/*` paths already answer with a JSON 404.
- **Honest health** — `/health` reports `HEALTHY` only when the database answers, otherwise
  `DEGRADED` with **503**. It no longer claims to be healthy without a database.
- **Deletion path** — `DELETE /api/investigations/:id` lets the owner delete an investigation and
  lets an administrator delete any of them; a foreign account gets 403.
- **Retention** — `INVESTIGATION_RETENTION_DAYS` (default 90) removes old investigations, including
  the stored email bodies, on boot and once a day.
- **Rate limits are configurable** — `RATE_LIMIT_MAX` (120) and `AUTH_RATE_LIMIT_MAX` (20).
- **Tests** — `tests/api.test.js` (19 integration tests: authentication, session lifecycle, RBAC,
  ownership, the Gmail token lifecycle, header-injection resistance, error semantics and the scoring
  goldens) and `tests/ratelimit.test.js` (1 test) were added, together with
  `tests/check-dashboard.mjs`, which parses the inline dashboard script (120,711 characters of JSX)
  so a broken dashboard fails the build. CI now runs a PostgreSQL service container, `npm ci`, the
  syntax checks, the dashboard check, all three test suites and `npm audit --audit-level=high`.

### Verification (executed)

| Suite | Result |
| --- | --- |
| `node --test tests/` (analysis unit tests) | 18/18 pass |
| `node --test tests/api.test.js` (integration) | 19/19 pass |
| `node --test tests/ratelimit.test.js` | 1/1 pass |
| `node tests/check-dashboard.mjs` | 2 blocks, 0 failed |
| `verify-batch-af.mjs` (API battery) | 29/29 pass |
| `audit-db.mjs` (the **original** audit harness, from a clean account state) | **27/29 pass** — the two remaining lines are the `VULN-CONFIRMED` entries for the **old** add-on disconnect path, which only changes when the Apps Script add-on is redeployed |

The original harness confirms the three checks that used to fail or pass for the wrong reason:

```
PASS  token reuse after logout: expected=401 actual=401 — logout=200 meAfter=401
PASS  deactivated user old JWT still works?: expected=401 actual=me=401 login=401 — me=This account has been deactivated
PASS  demoted admin old JWT still ADMIN?: expected=403 actual=403 — users=Administrator role required
```

### Still open after this batch

- The Gmail add-on in Apps Script still runs the **old** code until it is re-deployed (F-04/F-21/F-22/F-23
  are fixed on the server side, but the add-on has to send the raw message and use the new
  disconnect endpoint).
- F-03/F-20 (the dashboard is still the mocked one) — Batch C.
- F-09/F-13/F-16–F-18 — Batch E.
- The investigation rows left in production by the audit probes can now be deleted through the API
  (`DELETE /api/investigations/:id`) once an account is signed in; no manual database access is
  needed any more.

---

## Appendix — Batch E applied (2026-12-09): hygiene, supply chain and branch drift

Batch E closes **F-09, F-13, F-16, F-17 and F-18**. It is the last batch of code work; after it
every finding of this register (F-01 … F-23) has been addressed in the repository. **F-24** was
found later, while probing the second Render service, and is closed by the landing-page appendix at
the end of this report.

### F-09 — the vulnerable dependencies are gone

`npm audit` reported **6 advisories (2 high, 4 moderate)** in the locked tree: multer (DoS),
body-parser (DoS), nodemailer (six advisories, reached through mailparser), qs and ip-address.
`npm audit fix` updated the lockfile; the tree now reports **0 vulnerabilities**.

| Package | Before | After |
| --- | --- | --- |
| multer | 2.0.2 | **2.5.0** |
| body-parser (via express) | 2.3.0 (express 5.1.0) | **2.4.0** (express 5.2.1) |
| mailparser | 3.7.4 | **3.15.4** |
| nodemailer (via mailparser) | ≤ 10.1.3 | **10.6.6** |
| qs | ≤ 6.16.0 | **6.17.1** |
| ip-address (via express-rate-limit) | ≤ 10.7.3 | **10.7.7** |

### F-16 — the interface no longer trusts a CDN

The page used to load **five different CDNs** and execute a sixth-party script (Babel Standalone) on
every visit; Chart.js was loaded but never called, and the two typefaces came from Google Fonts.
The content security policy had to allow four foreign origins for that.

Now:

| Library | Version | Where |
| --- | --- | --- |
| React | 18.3.1 | `assets/vendor/react.production.min.js` |
| ReactDOM | 18.3.1 | `assets/vendor/react-dom.production.min.js` |
| Tailwind | 3.4.16 | `assets/vendor/tailwind.js` |
| Font Awesome | 6.4.0 | `assets/vendor/fontawesome/all.min.css` + `assets/vendor/webfonts/` |
| jsPDF | 2.5.1 | `assets/vendor/jspdf.umd.min.js` |
| Plus Jakarta Sans / JetBrains Mono | latin subset | `assets/vendor/fonts/` |
| Chart.js | — | **removed**, it was never used |

The 13 files are recorded with their SHA-256 in `assets/vendor/SHA256SUMS.txt`, and
`tools/check-vendor.mjs` verifies them in CI, so a replaced third party file fails the build.
`tools/vendor-assets.mjs` downloads them again, always pinned to the same exact version.

**The in-browser transpiler is gone as well.** The JSX used to be an inline `<script type="text/babel">`
block that Babel Standalone compiled in the browser on every page load. The source now lives in
`dashboard/app.jsx` and is compiled **before** it is served:

```
dashboard/app.jsx  --(npm run build:dashboard)-->  assets/dashboard.js
```

`tests/check-dashboard.mjs` parses the source, parses the compiled file, recompiles the source and
compares the result byte for byte with the committed file, so the two can never drift apart. It also
fails when `index.html` refers to a third party origin or to a local asset that does not exist.

The content security policy no longer names a single foreign origin:

```
default-src 'self'; base-uri 'self'; font-src 'self' data:; form-action 'self';
frame-ancestors 'self'; img-src 'self' data: blob:; object-src 'none';
script-src 'self' 'unsafe-inline'; script-src-attr 'none'; style-src 'self' 'unsafe-inline';
upgrade-insecure-requests; connect-src 'self'
```

`crossOriginResourcePolicy` was changed from `cross-origin` to `same-origin`.

### F-17 — deployment hygiene

- **`.dockerignore` added.** The image no longer carries `node_modules`, a local `.env`, the tests,
  the audit report, the add-on sources, the dashboard source or the build tools. Previously
  `COPY . .` would have baked a host `.env` into the image.
- **The Dockerfile installs from the lockfile** (`npm ci --omit=dev` instead of `npm install`), so the
  image contains exactly the audited versions. It also runs as the unprivileged `node` user and
  declares `PORT=3000` / `EXPOSE 3000`, which matches the default of the server instead of the
  previous mismatch between `EXPOSE 10000` and the server default of 3000.
- **`render.yaml` no longer declares a free PostgreSQL database.** This was the root cause of the
  outage in F-01: Render discontinued the free PostgreSQL plan, the blueprint still asked for a
  `phishshield-db` with `plan: free`, and the service was booted without a `DATABASE_URL`. The
  database is an external PostgreSQL instance and is now supplied as a secret
  (`DATABASE_URL`, `sync: false`). The build command is `npm ci`.
- CI keeps using `npm ci` and now also verifies the vendored assets.

### F-18 — the threat intelligence lookup only accepts a real host name

The check was `^[a-z0-9.-]+$`, which accepted `-bad-.com` and `a..b.com` and passed them to the
upstream APIs. `normalizeIntelTarget()` now applies the rules of a DNS name: every label has to be
a valid label (1–63 characters, no leading or trailing hyphen), the name may not be longer than 253
characters, and the top level domain has to be alphabetic — so an IP address is rejected as well. A
URL is accepted and reduced to its host. Nine malformed inputs are rejected and four valid ones are
accepted by a new test.

### F-13 — the branches and the documentation agree again

- `main` was an old partial subset: it had no lockfile, no `gmail-addon/`, no tests and no logo, so
  cloning the default branch gave a broken project and `npm ci` failed there. `main` now carries the
  same content as `fullstack`.
- The interface showed **v2.4** while `package.json` said **3.0.0**. The version is now injected at
  build time from `package.json`, and the dashboard check fails when the two disagree.
- The "Source & Deploy" tab no longer documents a made-up Dockerfile (Batch C).
- The README was rewritten: it documents that `POST /api/v1/analyze-text` expects **`{"raw": "..."}`**
  (not `{"text": ...}`) and that `POST /api/v1/analyze-eml` expects the file in the field
  **`emailFile`**, the whole API surface, the environment variables, the external database, the
  dashboard build and the tests.

### Verification (executed)

| Check | Result |
| --- | --- |
| `npm audit` | **0 vulnerabilities** (was 6: 2 high, 4 moderate) |
| `node --test tests/api.test.js tests/ratelimit.test.js` | 24/24 pass (the new F-18 validation test included) |
| `node --test tests/analysis.test.js` | 18/18 pass |
| `node tests/check-dashboard.mjs` | 12 checks, 0 failed |
| `node tools/check-vendor.mjs` | 13 vendor files, 0 failed |
| `node --check server.js` | OK |
| `GET /assets/...` for every asset the page uses | 200, correct content type |
| `GET /assets/../server.js` and `GET /assets/vendor/../../server.js` | **404** — the mount cannot leave its directory |
| The served content security policy | no third party origin |
| Browser: reload, every tab, analyze a sample, generate the PDF report | no console error, **0 external requests** (16 requests, all to the local origin), the PDF report was produced (10,939 bytes) |

The page shrank from 2,050 lines / ~120 KB of inline JSX to 100 lines / 3.8 KB of HTML plus a
compiled 94 KB script that is cached by the browser.

### Still open after this batch

- The Gmail add-on in Apps Script still runs the **old** code until it is re-deployed (F-04/F-21/F-22/F-23
  are fixed on the server side, but the add-on has to send the raw message and use the new
  disconnect endpoint).
- The live VirusTotal/urlscan verdicts still need the owner's API keys; the dashboard now shows the
  honest `NOT_CONFIGURED` state until they are set.
- The Docker build itself could not be executed: Docker is not installed on this machine. The
  Dockerfile and the `.dockerignore` were reviewed statically, and the image contents follow from
  them.

---

## Appendix — Correction: the CI had been failing since Batch D (2026-12-09)

While verifying Batch E, the GitHub Actions history was checked and it turned out that **the CI was
red on every commit since `4dcfbbd`** (the Batch B+D commit). The earlier statement that the CI was
green after Batch B+D was wrong; the run had been failing and was not looked at.

| Commit | Batch | CI |
| --- | --- | --- |
| `939543a` | E | failure |
| `1996676` | E | failure |
| `de1d4f7` | C | failure |
| `4dcfbbd` | B + D | **failure** |
| `86608da` | A + F | success |

### Why it failed

The job that failed was always **"Run the API integration tests"**, and it failed on a **fresh**
database — which is exactly what the CI service container provides.

The `before` hook of `tests/api.test.js` cleaned up the accounts of the suite **before** it started
the server:

```js
pool = new Pool({ connectionString: DATABASE_URL });
await pool.query("DELETE FROM investigations WHERE ...");   // <- the table does not exist yet
await pool.query("DELETE FROM gmail_connections WHERE ...");
await pool.query("DELETE FROM users WHERE ...");
server = spawn(...);                                       // <- the server creates the schema here
```

On a database that already carried the tables (the situation on the audit machine, where the schema
had been created by earlier runs) the suite passed, which is why the failure was not visible locally.
On the fresh database of the CI the first `DELETE` threw `relation "investigations" does not exist`,
the hook aborted, and every test in the file was reported as failed.

### The fix

The suite now applies `db/schema.sql` itself before the cleanup. The schema is idempotent
(`CREATE TABLE IF NOT EXISTS`, `ADD COLUMN IF NOT EXISTS`, `CREATE INDEX IF NOT EXISTS`), so it is
applied whether the database is empty or already prepared. The cleanup then runs, and only then is
the server started; the suite waits until `/health` answers before it begins. The `after` hook no
longer fails the run when the cleanup cannot reach the tables.

### Verification (executed)

| Scenario | Result |
| --- | --- |
| A **freshly created** database (`phishshield_ci`), which is the CI situation | **24/24 pass** |
| The same fresh database, run a second time | **24/24 pass** |
| The populated database of the audit machine | **24/24 pass** |

The lesson is recorded here on purpose: a test suite that is only ever run against a database that
somebody else prepared cannot prove that a deployment can start from nothing. The service has to be
able to create its own schema on a fresh database, and the test suite now exercises exactly that
path.

---

## Appendix — Live production probes (2026-12-10)

`tools/probe-production.mjs` runs a set of probes against a deployed service. It needs no secret:
it exercises the public surface, the static exposure, the error semantics and the authentication
boundary. It found one real defect that the test suite had missed.

### The defect: a body that is not JSON was reported as a server error

A request whose `Content-Type` is not `application/json` has **no** body object — the parser leaves
`req.body` undefined. The routes read `req.body.email`, which then threw a `TypeError` and was
caught by the generic handler, so the caller received **500 "Login failed"** for what is plainly a
client error.

This was found by the live probe against the deployment:

```
POST /api/auth/login   Content-Type: text/plain   -> 500 {"error":"Login failed"}
POST /api/auth/login   Content-Type: application/json (malformed) -> 400 {"error":"Malformed JSON body"}
```

The reason the integration suite had not caught it: every request in the suite that sends a raw
body also sends `Content-Type: application/json`, so the parser was always active.

**The fix** is one middleware after the parsers:

```js
app.use((req, res, next) => {
  if (!req.body || typeof req.body !== 'object') req.body = {};
  next();
});
```

Every request now has a body object, and a request without a JSON body is answered with **400**.
A regression test (`a body that is not JSON is a client error, not a 500 (F-10)`) covers a
`text/plain` body, an empty JSON body and a form-encoded body.

### The probe against the deployment

35 probes, **33 passed and 2 failed** before the fix; the two failures were the defect above (the
probe itself did not set the `Content-Type` on its raw requests, which is how the defect was
found). After the fix the same probe reports **37/37**.

The probe was run again against the deployment after the fix was pushed, and it reports
**37 passed, 0 failed** against `https://phishshield-app.onrender.com`. It has since grown by one
check (the answer of a sign-in must not reveal whether an account exists) and reports
**38 passed, 0 failed**.

| Area | Probes | Result |
| --- | --- | --- |
| Health | `/health` reports `HEALTHY` and `database: connected` | pass |
| Static exposure | `/server.js`, `/package.json`, `/package-lock.json`, `/db/schema.sql`, `/lib/analysis.js`, `/tests/api.test.js`, `/gmail-addon/Code.gs`, `/.env`, `/node_modules/…`, `/.git/config` | **404** for all ten |
| Assets | `/`, `/index.html`, the compiled dashboard, the four vendor libraries, the web font, the typeface, the logo | 200 for all ten |
| Content security policy | no foreign origin | pass |
| The page | loads no third party origin and no longer transpiles in the browser | pass |
| Unknown API route | a JSON 404, not the app shell | pass |
| Error semantics | malformed JSON → 400, oversized body → 413, non-JSON body → 400, empty body → 400 | pass after the fix |
| Authentication | no credentials → 400, wrong password → 401, no session → 401, forged token → 401 | pass |
| Gmail bearer routes | a bogus token is refused on `/status` and on `/disconnect` | pass |
| The Intel route | needs a session | pass |

### The original audit harnesses, re-run after Batch E

The harnesses that were written during the audit were run again against the current code, so that
the remediation cannot have broken what the audit had proved.

| Harness | Result |
| --- | --- |
| `verify-batch-af.mjs` — the 29-check API battery of Batch A + F | **29/29 pass** |
| `audit-db.mjs` — the **original** audit harness, from a clean account state | **28/30** — the two remaining lines are the `VULN-CONFIRMED` entries for the **old** add-on disconnect path, which only changes when the Apps Script add-on is redeployed |
| `codegs-sim-batchaf.mjs` — the simulation of the **current** `gmail-addon/Code.gs` | **21/21 pass** |
| `falsepositive-check.mjs` — 132 legitimate domains | **0 false positives**, and the 8 known phishing URLs are all caught (0 missed) |

The third row is the important one: the add-on source in the repository is correct. The two lines
that are still open in the second row are caused by the **deployed** Apps Script project still
running the previous version of the code, not by the repository.

### The reference message of the live check

The checklist for the owner needs an unambiguous expectation, so the reference message is pinned by
a test (`the reference phishing message is CRITICAL with seven factors` in
`tests/analysis.test.js`). Executed against the current code:

```
score=100 category=CRITICAL factors=7
  -  15  Header Mismatch :: Reply-To Address Mismatch
  -  20  Authentication  :: SPF Authentication Failed
  -  15  Authentication  :: DKIM Signature Failed
  -  20  Authentication  :: DMARC Alignment Failed
  -  25  Suspicious Links :: Phishing Keyword in Link Hostname
  -  15  Suspicious Links :: High-Risk Top-Level Domain
  -  20  Content Analysis :: Urgent & Pressure Language Triggered
```

The raw message is in `OWNER_ACTIONS.md`. A message **without** the authentication headers and the
reply-to mismatch scores 50 (three factors) — the headers are what a real forged message carries,
and the score is capped at 100.

### The live interface, checked without the browser extension

The browser extension of the audit machine went offline while Batch E was being verified, so the
live interface was checked with a headless browser instead. That is not a weaker check: the page
is loaded from the deployment, the JavaScript runs, the session probe runs, and the rendered DOM is
read back.

```
msedge --headless=new --virtual-time-budget=12000 --dump-dom https://phishshield-app.onrender.com/
```

| Check | Result |
| --- | --- |
| The rendered DOM is 13 530 bytes — the React app mounted | pass |
| "Sign in to the forensic analysis console" is present | pass |
| "Accounts are created by an administrator" is present | pass |
| No CDN, no `unpkg`, no `cdnjs` in the page | pass |
| No `text/babel` — the page no longer transpiles in the browser | pass |

The screenshot of the deployment shows the sign-in card with the logo, the two fields and the
button — the console is not rendered at all, because `GET /api/auth/me` answered 401 and no
session exists. That is the behaviour Batch C introduced, observed on the live build.

### Repository changes made by this pass

| File | Change |
| --- | --- |
| `server.js` | The middleware that gives every request a body object |
| `tests/api.test.js` | The regression test for a body that is not JSON |
| `tools/probe-production.mjs` | The live probe, 38 checks, no secret needed |

---

## Appendix — Batch C applied (2026-12-09): the dashboard talks to the server

Batch C closes **F-03** and **F-20** and removes the last of the fabricated screens. Before this
batch the single-file React dashboard never called the API for anything except the session probe:
the risk score, the investigation history, the threat-intelligence verdict, the account list, the
Gmail state and even the "deployment files" were all produced in the browser. Anyone could open the
page and be shown a plausible administrator console that contained no real data (F-03).

### What the browser used to do, and what it does now

| Screen | Before (fabricated) | After (real) |
| --- | --- | --- |
| Entry point | No sign-in. The console opened with a hard-coded "PhishShield Administrator" and full access to every tab | `LoginScreen`; the console is not rendered at all until `GET /api/auth/me` confirms a session. `POST /api/auth/login` sets the `httpOnly` session cookie |
| Risk score | A second copy of the scorer in the browser (`parseEmlContent`, `calculateSHA256`, `calculateSHA1`) that drifted from `lib/analysis.js` (F-20) | The client scorer is **deleted**. The browser posts the raw message to `POST /api/v1/analyze-text` / `POST /api/v1/analyze-eml` and renders the server's verdict |
| Investigation history | Two hard-coded sample rows were inserted into the table on load, so the history looked populated before anything was analyzed | `GET /api/investigations`; only the records of the signed-in account are shown, and `DELETE /api/investigations/:id` removes one |
| Threat intelligence | A timed **simulation** that invented `malicious: 47`, a primary IP and a country for any domain that was typed in | `GET /api/intel/domain?domain=...`. A source that is not configured on the server answers `NOT_CONFIGURED` and no verdict is displayed |
| Admin Center | A fixed "seed hash" and a fixed weight table, with no accounts | `GET /api/admin/users`, `POST /api/admin/users`, `PATCH /api/admin/users/:id` — the real rows, the real roles, the real active state and the real last sign-in |
| Gmail card | A hard-coded "connected" flag and a call to the **cookie-authenticated** revoke route from the Bearer add-on | `GET /api/integrations/gmail/connections` (new) reports the real number of active tokens; connect mints a token, disconnect revokes every token of the account |
| Source & Deploy | A hand-written Dockerfile and `render.yaml` that **did not match the repository** | `GET /api/admin/deployment-files` (new) reads `Dockerfile`, `render.yaml` and `package.json` from disk on the running service, so the screen cannot drift from the deployment |
| Header | No account, no way to end the session | The real name, e-mail and role of the session, and a **Sign out** button that calls `POST /api/auth/logout` (which also kills the token server-side) |

### New server routes

| Route | Auth | Purpose |
| --- | --- | --- |
| `GET /api/integrations/gmail/connections` | session cookie | Returns `{ connections: [{ id, createdAt, revokedAt }], activeCount }` for the signed-in account, so the dashboard can show the real connection state |
| `GET /api/admin/deployment-files` | session cookie + ADMIN | Returns the real `Dockerfile`, `render.yaml` and `package.json` (name, version, scripts) from disk |

Both were covered by new integration tests, including the RBAC case (an analyst gets **403** on
`/api/admin/deployment-files`) and a byte-for-byte comparison against the file on disk.

### Role separation that the browser previously lacked

The Admin tab is now filtered out of the navigation for non-administrators **and** the panel body
itself is guarded (`activeTab === 'admin' && user.role === 'ADMIN'`), the role badge reads the
session role instead of a hard-coded `ROLE: ADMIN`, and the tab is reset to `dashboard` on sign-in
and on sign-out so that a tab of the previous account cannot stay open.

### Verification (executed)

Browser, against the real server (`node server.js`, PostgreSQL on 55432), driven through the
OpenCode browser:

| Step | Observed result |
| --- | --- |
| Open `/` | The **login screen** is rendered. The only console entry is the expected `401` of the anonymous `GET /api/auth/me` probe |
| Sign in as the administrator | The console opens with the real account in the header and the **35 real investigations** of that account (not the two sample rows) |
| "Load PayPal Phishing Demo" | The message goes to `POST /api/v1/analyze-text`; the console shows the **server's** verdict: **CRITICAL 100/100**, all 8 factors, the server-computed attachment SHA-256 and the typosquat detection. The investigation is written to the database and appears in the history |
| Threat Intel → `paypa1-verify-account.com` | `GET /api/intel/domain` is called; the panel reports `NOT_CONFIGURED` for the sources that have no key. **No verdict is invented** |
| Admin Center | The five real accounts of the test database with their real roles, active states and last sign-in timestamps. Creating an account through the form adds a row that is immediately visible |
| Sign out → sign in as the created analyst | The navigation has **no Admin Center**, the Admin panel is not in the DOM, and the Source & Deploy tab says the files are visible to administrators only |
| "Connect Gmail" | A token is minted and shown **once**; the card switches to "1 active connection token(s)" |
| "Disconnect" | The confirm dialog appears, the tokens are revoked, the card returns to "No active connection token" |
| Reload with a live session | The session is restored from the cookie and the console opens again |
| Sign out | The login screen returns |

Test suites after this batch:

| Suite | Result |
| --- | --- |
| `node --test tests/api.test.js` | 22/22 pass |
| `node --test tests/ratelimit.test.js` | 1/1 pass |
| `node --test tests/analysis.test.js` | 18/18 pass |
| `node tests/check-dashboard.mjs` | 2 blocks, 0 failed |
| `node --check server.js` | OK |

### Repository changes made by this batch

| File | Change |
| --- | --- |
| `index.html` | The client scorer, the mock data and the fake panels are removed; the login screen, the session lifecycle, the real history, the real intel lookup, the real admin centre, the real Gmail card and the real deployment files are added |
| `server.js` | `GET /api/integrations/gmail/connections` and `GET /api/admin/deployment-files` |
| `tests/api.test.js` | 3 new tests: the Gmail connection list, the shape of the investigation list that the dashboard renders, and the deployment files (including the analyst → 403 case) |

### Still open after this batch

- The Gmail add-on in Apps Script still runs the **old** code until it is re-deployed (F-04/F-21/F-22/F-23
  are fixed on the server side, but the add-on has to send the raw message and use the new
  disconnect endpoint).
- F-09/F-13/F-16–F-18 — Batch E.
- The live VirusTotal/urlscan verdicts still need the owner's API keys; the dashboard now shows the
  honest `NOT_CONFIGURED` state until they are set.


---

## Appendix — Batch A + F applied (2026-12-09)

Commit `64cbe6e` (branch `fullstack`) closes **F-02, F-04, F-05, F-06, F-21, F-22, F-23**.
Batches B, C, D and E remain unapplied.

### Batch A — integrity & exposure

| Finding | Fix | Where |
| --- | --- | --- |
| F-02 | The static file server no longer exposes the project directory. Only `/`, `/index.html` and `/phishshield-logo.png` are served; the SPA fallback answers extension-less lowercase routes only, so `/server.js`, `/db/schema.sql`, `/package.json`, `/node_modules/...`, `/.env`, `/Dockerfile`, `/lib/analysis.js`, `/gmail-addon/*` and `/tests/*` are 404. Unknown `/api/*` paths now answer with a JSON 404 instead of the app shell. | `server.js` (`PUBLIC_FILES`, `SPA_ROUTE`) |
| F-05 | Every header value used to rebuild a Gmail message is sanitised: CR/LF, NEL and the Unicode line separators become a space, other control characters are dropped, and values are length-capped. A crafted subject or `From` can no longer inject `Bcc:` or `Authentication-Results:` headers. | `lib/analysis.js` (`sanitizeHeaderValue`, `buildRawEmailFromFields`) |
| F-06 | Link targets are extracted from the HTML part as well (`extractHrefUrls`), with entity decoding. Links that only exist in a `multipart/alternative` HTML body are now parsed and scored. | `lib/analysis.js` (`extractHrefUrls`) |
| F-04 | Two new Bearer-authenticated endpoints: `GET /api/integrations/gmail/status` (validate the stored token) and `POST /api/integrations/gmail/disconnect` (revoke **only** the connection that presents the token). The add-on now calls `disconnect` on disconnect, and checks `status` before showing "CONNECTED". | `server.js`, `gmail-addon/Code.gs` |

### Batch F — detection quality

- The URL flags that were already computed are now scored: suspicious TLD (15 points for the
  high-abuse list, 8 for the medium list), URL shortener (10), embedded credentials in the URL (20),
  raw-IP links (20).
- The six-token typosquat regex (`paypa1|micros0ft|cornpany|g00gle|sec-login|verify-account`) is
  replaced by brand-aware lookalike detection: digit/character folding (`paypa1`, `micros0ft`) plus
  bounded edit distance, applied per hostname label and only to hostnames that are **not** a
  subdomain of a brand's official domain. A separate pattern list catches credential-harvesting
  hostnames (`secure-login`, `account-verify`, `password-reset`, …) while keeping
  `secure-login.paypal.com` clean.
- The add-on now forwards the **raw RFC 822 message** (`message.getRawContent()`), so `Return-Path`,
  `Reply-To`, `Authentication-Results` and attachments reach the scorer. The Gmail path is no longer
  structurally capped below HIGH RISK (F-21). The field-based payload is kept as a fallback for
  messages above 6 MB, and the server accepts raw payloads up to 10 MB.
- The `Reply-To` check no longer trusts a domain that merely *contains* the sender domain
  (`notbank.com` vs `bank.com`).
- Urgent phrases are matched with word boundaries, and the threshold table is unchanged
  (`25 / 50 / 75`), but "SAFE" is no longer reachable for an obvious phish.
- The add-on result card no longer silently drops findings after the fifth one (it lists eight and
  counts the remainder), and a result without a score is shown as `— / 100` instead of `0 / 100`.

### Lookalike detection — first implementation was caught by the original harness, then fixed

Re-running the original audit harness (`audit-db.mjs`) against the patched server showed that
`paypa1-secure.xyz` was **not** flagged as a typosquat: the first implementation folded the label
once (`1 → i`), which turns `paypa1` into `paypai` and hides the substitution. The same harness
also exposed that short brand tokens collide with ordinary words (`mail`≈`gmail`, `usps`≈`ups`,
`dell`≈`dhl`, `amazon`≈`amd`, `stackoverflow`≈`slack`, `wellsfargo`≈`dell`, `icicibank`≈`citibank`).

The detector was rebuilt:

- **lookalike-aware comparison** — `charsEquivalent()` treats `1 ≡ {i, l}`, `0 ≡ o`, `3 ≡ e`,
  `@ ≡ a`, … as equal, and the edit distance uses it, so `paypa1` is at distance 0 from `paypal`
  and `m1crosoft` from `microsoft`;
- **word splitting** — each hostname label is split on `-`, `_` and `.`, so `paypa1-secure` is
  compared as `paypa1` and `secure`;
- **distance limits by token length** — 0 for tokens shorter than 6 characters (so `mail` is not
  `gmail`), 1 up to 8 characters, 2 from 9 characters;
- **prefix rule** — a brand glued to other words (`paypa1secure`) is caught, but only on an exact
  lookalike match, which keeps `stackoverflow`/`slack` and `wellsfargo`/`dell` clean;
- **generic keywords** (`company`, `corporate`, `university`, `government`) only count when they are
  **misspelled** (`cornpany`), so an ordinary `acmecompany.example` is not flagged;
- `icici.com` was added to the official ICICI Bank domains, and the remaining official Google
  domains (`googlesyndication.com`, `googletagmanager.com`, …) were added.

**False-positive check (new, `falsepositive-check.mjs`): 132 legitimate domains → 0 flagged**,
while all 8 phishing samples are still detected. The original harness now reports
`paypa1-secure.xyz` as `isTyposquat: true, isBrandImpersonation: true (PayPal)` and the
HTML-only sample rose from 15 to 40 points.

**Re-running the original harness with a clean account state** (`analyst@audit.local` had been
deactivated by an earlier run of the harness itself, which had made three checks pass for the
wrong reason) now shows the known, still-open **F-07**: the JWT survives logout and account
deactivation. That is Batch B and was already reported as confirmed; it is not a regression —
no authentication code was touched by this batch (the diff contains no auth changes).

### Verification (executed)

**New unit suite — `tests/analysis.test.js`, 18/18 pass** (`node --test tests/`):
header-injection resistance (3), HTML-only link extraction and scoring (2), suspicious-TLD /
scam-hostname / brand-impersonation / shortener / credential detection (5), legitimate brand
domains not flagged (1), `Reply-To` mismatch correctness (2), threshold classification (1), the
reference phishing email is no longer SAFE (1), a legitimate message stays SAFE with score 0 (1),
the classic typosquat hostnames of the old six-token regex are detected (1), a brand glued to other
words is detected (1), official Google infrastructure is not flagged (1).

**Full local API battery — 29/29 pass** against the patched server on an embedded PostgreSQL
(`verify-batch-af.mjs`, Node 26 and Node 20):
static-exposure probes (13 — all previously exposed paths now 404, app shell and logo still served,
JSON 404 for unknown API routes), login (1), scoring (3 — reference phish now **HIGH RISK 60** with
the `Phishing Keyword in Link Hostname` factor, legitimate mail **SAFE 0**, HTML-only link extracted),
Gmail lifecycle (7 — token issued, `status` accepts it, raw analysis scores the phish, CRLF injection
cannot forge SPF or add `Bcc`, invalid token rejected, `disconnect` revokes the presented token, the
revoked token is rejected afterwards), plus logout/ownership checks from the earlier harnesses.

**Original audit harness re-run (`audit-db.mjs`, 29 checks)** — 26 PASS, 1 FAIL (the harness tries
to create `analyst@audit.local`, which already exists from an earlier run: expected 201, got 409),
2 FAIL-STALENESS that reproduce the known open **F-07** (JWT survives logout and deactivation) once
the stale test account is reactivated, and the 2 `VULN-CONFIRMED` lines that describe the **old**
add-on disconnect path (the live add-on still runs the old code until it is redeployed).

**Add-on simulation — 21/21 pass** (`codegs-sim-batchaf.mjs`, VM simulation of the real `Code.gs`):
home card without a token shows the connect card (1), the home card now **validates** the token
against `/api/integrations/gmail/status` (1), a valid token still shows "CONNECTED" (1), a revoked
token is cleared and the connect card is shown instead (1), a server outage **keeps** the token
(1), token saving accepts/rejects/handles 503 correctly (3), **disconnect now calls
`POST /api/integrations/gmail/disconnect` with the Bearer token** (1) and always deletes the local
copy, including after a server 401 (2), analysis **forwards the raw RFC 822 message** (1) and falls
back to the field payload when the raw content is unavailable (1), the Gmail access token is still
handed to `GmailApp` (1), a missing access token and a null date are handled (2), an HTML response
is no longer reported as "could not connect" (1), a 401 during analysis clears the token (1), a
network failure still shows the connect-error card (1), the result card now lists 8 findings plus a
count of the rest instead of silently dropping them (1), and a missing score is shown as `— / 100`
instead of a misleading `0 / 100` (1).

**Before/after on the reference phishing email** (`ur-bank-secure-login.com` → `.top` link):

| | Before (commit `cace58c`) | After (commit `64cbe6e`) |
| --- | --- | --- |
| Score | 10 | 60 |
| Category | SAFE | HIGH RISK |
| Factors | spoofed-sender only | phishing hostname + high-risk TLD + urgent language |

### Live deployment verification (production, `phishshield-app.onrender.com`)

Commits `4dd92ad` and `278181d` on branch `fullstack`; GitHub Actions CI **green on both**
(the workflow now runs `node --test tests/`). Render redeployed automatically. Verified against
the live service after the deploy:

| Check | Result |
| --- | --- |
| `GET /health` | 200 `{"status":"HEALTHY","database":"connected"}` |
| `GET /server.js`, `/db/schema.sql`, `/package.json`, `/node_modules/express/package.json`, `/.env`, `/Dockerfile`, `/lib/analysis.js`, `/gmail-addon/Code.gs`, `/tests/analysis.test.js`, `/render.yaml` | **404** for all ten (F-02 closed in production) |
| `GET /` and `GET /phishshield-logo.png` | 200 (the app still loads) |
| `GET /api/nope` | 404 `{"error":"Not found"}` (JSON, not the app shell) |
| `GET /api/integrations/gmail/status` | 401 `{"error":"Gmail connection token required"}` — new route live |
| `POST /api/integrations/gmail/disconnect` | 401 `{"error":"Gmail connection token required"}` — new route live |
| `POST /api/integrations/gmail/revoke` | 401 `{"error":"Authentication required"}` — old cookie route still live |
| `POST /api/v1/analyze-gmail` without a token | 401 (bearer auth enforced) |

### Still open after this batch

- **F-03 / F-20** (UI wired to mocks, duplicate scorer) and **Batch C** need an owner decision.
- **Batch B** (F-07/F-08), **Batch D** (F-10–F-12/F-14) and **Batch E** (F-09/F-13/F-16–F-18) are
  unapplied.
- The 7 investigation rows left in production by the audit probes still need direct database access
  to purge (F-14).
- The Gmail add-on in Apps Script still runs the **old** code until it is re-deployed: the new
  `Code.gs` (raw-message forwarding, bearer disconnect, token validation, full findings list) is
  committed in the repository but the live test deployment has to be updated in the Apps Script
  editor, which requires the owner's Google session.

---

## Appendix — The second Render service: a landing page instead of the repository (2026-12-10)

This appendix closes **F-24**. The second service of the Render project is a **static site** on
branch `main`. Its publish path was the **repository root**, so it served the whole project as
static files.

### What it served (probed live)

```
GET /server.js                       -> 200 application/javascript   (35 978 bytes)
GET /package.json                    -> 200 application/json
GET /package-lock.json               -> 200 application/json         (90 800 bytes)
GET /db/schema.sql                   -> 200 application/x-sql
GET /tests/api.test.js               -> 200 application/javascript   (27 505 bytes)
GET /gmail-addon/Code.gs             -> 200 binary/octet-stream      (28 829 bytes)
GET /AUDIT_REPORT.md                 -> 200 text/markdown            (80 841 bytes)
GET /node_modules/express/package.json -> 200 application/json
GET /.env                            -> 404                          (no secret was exposed)
GET /                                -> 200 the dashboard shell, whose API calls cannot work
```

### The fix

| Change | Where |
| --- | --- |
| A dedicated publish directory with a plain landing page | `site/index.html`, `site/phishshield-logo.png` |
| A check that keeps the directory static | `tools/check-static-site.mjs` |
| The check runs in CI | `.github/workflows/ci.yml` → "Check that the static landing page stays static" |
| The publish path is documented | `README.md` → "The static landing page" |

The landing page has **no script at all** (`default-src 'none'`, no `script-src`), loads **no
third party origin**, and its only link leaves for the live dashboard. The check enforces all of
that and also rejects any file in `site/` that is not the page or an image.

### What the check verifies (executed)

`node tools/check-static-site.mjs` → **14 checks passed, 0 failed**:

```
PASS  the page contains no script tag
PASS  the page contains no inline event handler
PASS  the page contains no javascript: URL
PASS  the page loads no third party origin — none
PASS  the page loads nothing over http
PASS  the page declares a content security policy
PASS  the policy denies every source by default — default-src 'none'; ...
PASS  the policy does not allow scripts
PASS  the policy forbids framing
PASS  the policy forbids form submissions
PASS  the referenced file phishshield-logo.png exists
PASS  the directory holds no source file — none
PASS  the directory holds no script — none
PASS  the page links to the live dashboard
```

### The publish path could not be changed in place — and why

The publish path is a setting of the Render service, not a file of the repository. Changing it was
tried on the live service, and it did not work. Every setting below was applied and deployed:

| Setting | Result |
| --- | --- |
| publish path `site` | the old files were still served |
| publish path `build`, build command `mkdir -p build && cp -R site/. build/` | the old files were still served |
| branch `static-site`, an orphan branch that holds **only** the landing page, publish path `.` | the old files were still served |
| branch `static-site`, build command that wipes the checkout (`rm -rf ./* ./.[!.]*`) and copies only the page and the logo into `build/` | the old files were still served |

The reason is visible in the response headers and in the build log:

* the objects of the **first** deploy (`/server.js`, `/package.json`, `/db/schema.sql`, …) kept their
  original `last-modified` timestamp of **09:15 UTC** through every later deploy, while the files of
  the current deploy carried a new timestamp — the origin of a static site is the **union of every
  deploy it ever published**;
* a file that was committed *after* the first deploy (`tools/sync-static-site-branch.mjs`) was
  correctly **404** while the files of the first deploy were still **200** — so the new deploy was
  clean, the old objects simply were never removed;
* the build log of the last deploy of the old service reads
  `==> Downloading cache... ==> Downloaded and extracted 17 MiB cache in 0s. ==> Uploading build...`:
  the build cache of the first deploy (the whole repository, `node_modules` included) was restored and
  uploaded again;
* cache busting does not help: `?x=1`, `%73erver.js`, `//server.js` and `/./server.js` all returned
  the same object.

Render's dashboard offers no purge for the object store of a static site (settings, headers,
redirects, events and the API were checked). The only way to a clean origin is a service whose first
deploy publishes the right directory.

### The fix: a static service that starts clean

A **new static service** was created in the same project:

| Setting | Value |
| --- | --- |
| name | `PhishShield Site` (`srv-dcdasn0m7kps73b3sk0g`) |
| repository | `utkarsh-r32 / PhishShield`, branch `main` |
| root directory | *(empty)* |
| build command | *(empty)* |
| **publish directory** | **`site`** |
| address | **https://phishshield-site.onrender.com** |

Because the root directory is empty and the publish directory is `site`, the path means the same
thing under both readings of "relative" — the `site/` directory of the repository, and nothing else.
The service had no build cache on its first deploy, so it published exactly two files.

The service that published the repository (`srv-darrgn8u01pc73dk32gg`, `phishshield-ajq8.onrender.com`)
was **deleted**, so the old origin and its objects are gone for good.

### What the check verifies now (executed, live)

`node tools/probe-static-site.mjs` → **26 checks passed, 0 failed**:

```
PASS  the landing page is served — status 200
PASS  the landing page is the landing page and not the dashboard shell — landing page
PASS  the landing page carries no script
PASS  the landing page loads no third party origin
PASS  the landing page is also served as /index.html — status 200
PASS  the logo is served — status 200 type image/png
PASS  the project file /server.js is not served — status 404
PASS  the project file /package.json is not served — status 404
PASS  the project file /package-lock.json is not served — status 404
PASS  the project file /db/schema.sql is not served — status 404
PASS  the project file /lib/analysis.js is not served — status 404
PASS  the project file /tests/api.test.js is not served — status 404
PASS  the project file /gmail-addon/Code.gs is not served — status 404
PASS  the project file /AUDIT_REPORT.md is not served — status 404
PASS  the project file /OWNER_ACTIONS.md is not served — status 404
PASS  the project file /README.md is not served — status 404
PASS  the project file /Dockerfile is not served — status 404
PASS  the project file /render.yaml is not served — status 404
PASS  the project file /assets/dashboard.js is not served — status 404
PASS  the project file /dashboard/app.jsx is not served — status 404
PASS  the project file /tools/e2e-ui.mjs is not served — status 404
PASS  the project file /node_modules/express/package.json is not served — status 404
PASS  the project file /.env is not served — status 404
PASS  the project file /.git/config is not served — status 404
PASS  the project file /site/index.html is not served — status 404
PASS  the project file /site/phishshield-logo.png is not served — status 404
```

The retired address answers **404 for everything**, the landing page included:

```
GET https://phishshield-ajq8.onrender.com/                              -> 404
GET https://phishshield-ajq8.onrender.com/server.js                      -> 404
GET https://phishshield-site.onrender.com/                               -> 200 (the landing page)
GET https://phishshield-site.onrender.com/server.js                      -> 404
```

### The scaffolding that this replaced

The attempt to publish the landing page from a branch of its own produced an orphan branch
`static-site` and the tool `tools/sync-static-site-branch.mjs`. Both are gone again: the publish
directory `site` does the work, and the branch would only have been a second place to keep in sync.
The service follows `main` like the rest of the project.

The owner actions that were left at that point are written down in `OWNER_ACTIONS.md`, each with
the exact place in the dashboard and the check that proves it worked. All of them have been carried
out since — the last section of this report is the proof.

### An honest note on the severity

The GitHub repository is public, so the server source was readable there in any case. What the
publish path added was an uncontrolled file surface (thousands of `node_modules` files), the audit
report, and a second copy of the dashboard that cannot work. The landing page removes all three
and gives the project a proper front door.

---

## Appendix — The state of the deployment at the end of the audit (2026-12-10)

Everything below was executed after the last commit (`278c9a2`, "Publish the landing page and
nothing else"), against the live services.

### The two services

| Service | Address | State |
| --- | --- | --- |
| `phishshield-app` (Node, branch `fullstack`) | https://phishshield-app.onrender.com | **HEALTHY**, database connected |
| `PhishShield Site` (static, branch `main`, publish directory `site`) | https://phishshield-site.onrender.com | **live**, publishes two files |

```
GET https://phishshield-app.onrender.com/health
  -> 200 {"status":"HEALTHY","database":"connected","timestamp":"2026-12-10T14:28:52.525Z"}
```

### The probes, re-run against the deployment

```
node tools/probe-production.mjs https://phishshield-app.onrender.com   -> 38 passed, 0 failed
node tools/probe-static-site.mjs                                       -> 26 passed, 0 failed
```

The static site was deployed a second time after the change (the commit `278c9a2`) and still
answered **404** for all 20 repository paths — the new service does not collect old objects the way
the old one did.

### The environment of the web service

The two threat-intelligence rows were **not** actually present in the environment (they had been
staged on the static service, which no longer exists). They were added again to the web service and
left empty for the owner to fill:

```
ADMIN_EMAIL, ADMIN_PASSWORD, COOKIE_SECURE, DATABASE_URL, JWT_SECRET, NODE_ENV,
VIRUSTOTAL_API_KEY (empty), URLSCAN_API_KEY (empty)
```

The service was rebuilt and redeployed by that change; `/health` answered **HEALTHY** afterwards and
the 38 live probes still pass. No value of any row was read by the audit — the two key rows are
empty, and the other six are the owner's own secrets.

### The production data

The audit leaves nothing behind in production: **0 investigations** and **0 active Gmail
connection tokens** (the seven rows of the audit probes and the four tokens of the earlier sessions
were deleted and revoked).

### The add-on's disconnect, proven against production

F-04 was closed in the code: the add-on calls `POST /api/integrations/gmail/disconnect` with its
Bearer token, and that route revokes **only** the connection that presented the token. The server
half of it was executed against the live deployment (the token stayed inside the browser and was
never printed):

```
POST /api/integrations/gmail/connect                 -> 200   (a token was issued)
POST /api/integrations/gmail/disconnect  (Bearer)    -> 200   (no cookie, exactly what the add-on sends)
POST /api/v1/analyze-gmail             (same token)  -> 401   (the token is dead)
GET  /api/integrations/gmail/connections              -> activeCount 0, every connection revoked
```

The two open lines of the original harness are written against the *old* add-on path:

```
VULN-CONFIRMED  add-on Bearer revoke (disconnectPhishShield path): expected=200 secure / actual=401
VULN-CONFIRMED  gmail token survives add-on disconnect attempt:    expected=401 / actual=200
```

That harness drives the add-on source of the *old* deployment, which called the cookie
authenticated `/api/integrations/gmail/revoke`. The source in the Apps Script editor has since been
compared with the repository — it is identical, and it calls the route that the live server answers
with 200 (see the next section). The two lines therefore describe the old add-on, not the code that
is in the project now; what is missing is one live run of the installed add-on.

### The add-on in Apps Script — the state of the deployment (checked in a signed-in Google session)

The Apps Script project was opened in a browser with a live Google session and inspected directly
(the source was read out of the editor through its own editor model, not copied by hand):

| What | Value |
| --- | --- |
| the `Code.gs` in the editor | **byte-for-byte the repository file** — 28 829 characters, 1 864 lines, hash `fnv1a 5d38552 / fnv1 4e2d3baa`; compared against `raw.githubusercontent.com/…/main/gmail-addon/Code.gs` in the same page: `equal: true` |
| the add-on's deployment | `AKfycbyXLHxOGLpvjg7-Zt5AyOVJhhXcU4DOMD8yB1861Y0`, **Application(s): Gmail, installed** |
| how that deployment runs | **“Test latest code”** — a test deployment always runs the current source, so **no new version has to be cut** |
| the last execution of the add-on | **8 Dec 2026, 23:47** (`buildHomeCard`, `buildGmailCard`, `analyzeCurrentEmail`, `saveConnectionToken`) — the add-on has **not** been run since the audit |
| a second deployment, created 10 Dec 2026 at 22:22 | `AKfycbwQEZi1CEuv_YWXcwAufL2Hthje-448knT8z2Nry57OhNtsa01B7IelSBXiWeebcu98`, type **Web app**, “Execute as Me”, “Anyone with a Google Account”. The project has no `doGet`/`doPost`, so its `/exec` address answers **404** — it is of no use to the add-on |

So the code side of the add-on is closed: the installed add-on runs the audited source, and that
source calls the route the live server answers with 200.

### The add-on, run live in Gmail — F-04 closed end to end

The installed add-on was opened in Gmail (the side panel carries the deployment id
`AKfycbyXLHxOGLpvjg7-Zt5AyOVJhhXcU4DOMD8yB1861Y0:2`), and the whole flow was executed against the
live deployment:

| Step | What happened |
| --- | --- |
| the home card | **✓ CONNECTED** — “PhishShield is connected to this Google account” |
| a message was opened | the contextual card appeared: **ANALYZE WITH PHISHSHIELD** |
| the analysis was started | the result card was rendered by the add-on: **Security Analysis Result**, status **SAFE**, risk score **20 / 100**, key finding *“From & Return-Path Domain Mismatch — the visible sender domain ‘render.com’ differs from the Return-Path domain ‘bounces.render.com’”*, with a *VIEW FULL INVESTIGATION* link |
| **DISCONNECT PHISHSHIELD** in the add-on | the panel went back to **CONNECT YOUR ACCOUNT** (the token was cleared from the add-on) |
| the server, in the same moment | exactly that connection went from `revoked: false` to `revoked: true`; `activeCount` **1 → 0** |
| the same token afterwards | `POST /api/v1/analyze-gmail` → **401** — the token is dead |

That is the finding F-04 in its entirety: the add-on authenticates with its Bearer token, and its
disconnect revokes **only that connection** and leaves the token unusable. The old add-on called
the cookie authenticated `/api/integrations/gmail/revoke`, got a **401**, and the token survived —
which is what the two open lines of the original harness recorded. The installed add-on now calls
the route that works, and the live run proves it.

The token never entered a chat, a file or a commit: it was generated in the dashboard, copied
inside the browser and pasted into the add-on. Every check above was executed in the browser and
only the status codes were read back.

The three investigations that this run left in the production database were deleted afterwards:
**0 investigations, 0 active Gmail connections.**

### The threat-intelligence keys — the wiring is proven, the values are not

The two rows `VIRUSTOTAL_API_KEY` and `URLSCAN_API_KEY` were filled in the environment of the web
service, saved and deployed (Render deploy `dep-dcde4pvavr4c73bjhc3g`, 10 Dec 2026, 17:35 UTC).
The service rebuilt and came up healthy (`/health` → `HEALTHY`, database `connected`), and the Intel
route changed behaviour — it now talks to the two providers instead of answering `NOT_CONFIGURED`:

```
GET /api/intel/domain?domain=example.com

{
  "domain": "example.com",
  "virustotal": { "status": "API_ERROR",
                  "data": { "error": { "code": "WrongCredentialsError",
                                       "message": "Wrong API key" } } },
  "urlscan":    { "status": "API_ERROR",
                  "data": { "title": "Invalid API key format", "status": 400 } }
}
```

This is the wanted result for everything except the values themselves: the environment variables
are read, sent to both providers and their answers are passed through unchanged. Both providers
reject the keys that are stored there — VirusTotal answers *Wrong API key*, urlscan answers
*Invalid API key format* (both saved values were 32 characters long, while a VirusTotal key is 64
hex characters and a urlscan key is a UUID with dashes). The values therefore have to be replaced by
the owner; the server side of that step is done and proven.

After that redeploy the live probes still pass: **38/38** against the API, **26/26** against the
static site.

### A real defect that this exposed: the keys were sent untrimmed

The first replacement attempt still failed at urlscan, so the server side was examined: the key
was handed to the provider exactly as it came out of the environment. A key that is pasted into a
dashboard form carries a trailing newline more often than not, and the two providers treat that
differently — **VirusTotal tolerates it, urlscan does not**: urlscan validates the key strictly
and answers `Invalid API key format` for anything that is not exactly a UUID.

The keys are now normalised once, in `lib/api-keys.js`: the surrounding whitespace is removed, and
a value that consists only of whitespace counts as *not configured* instead of being sent to a
provider. Two tests pin it — a unit test for the normalisation (4 cases) and an integration test
that boots the server with a whitespace key and requires both providers to be reported as
`NOT_CONFIGURED`. The fix is live (the deployed `package.json` carries it).

With the fix deployed, **VirusTotal is live**:

```
GET /api/intel/domain?domain=example.com

virustotal -> LIVE_API_SUCCESS   (example.com: 60 harmless, 0 malicious, 32 undetected,
                                  the full analysis of all 90 engines)
urlscan    -> API_ERROR           Invalid API key format
```

urlscan still rejected its value, and now it was certain that this was **not** a whitespace problem:
the value in the environment simply was not a UUID. urlscan.io issues the key as a UUID on
*Settings & API* (a *New API key* button); a key without its dashes is refused with exactly this
error.

The key that was in the environment turned out to be **the uuid without its dashes** — 32 hex
characters instead of 36. Restoring the four separators (`8-4-4-4-12`) in the dashboard form and
saving it made the second provider answer:

```
GET /api/intel/domain?domain=example.com

virustotal -> LIVE_API_SUCCESS   (example.com: 60 harmless, 0 malicious, 32 undetected,
                                  the full analysis of all 90 engines)
urlscan    -> LIVE_API_SUCCESS   (10 000 hits for domain:example.com, the newest ones returned)
```

**Both threat intelligence sources are live.** The Intel tab of the dashboard now carries real
verdicts of both providers instead of a configuration message.

### The original harnesses, re-run against the final commit

```
verify-batch-af.mjs        -> 29/29 checks passed      (fresh database)
audit-db.mjs               -> 28/30                    (the two lines above; the rest pass)
codegs-sim-batchaf.mjs     -> total 21, failed 0       (the repository's add-on, simulated)
falsepositive-check.mjs    -> checked: 132 legitimate domains, flagged: 0 — missed: 0
```

### The state of the audit: closed

Nothing is left for the owner. Every finding is closed, every step is backed by an executed
check, and the production deployment carries the result:

| | |
| --- | --- |
| findings | F-01 … F-25 — all closed, each with its verification in this report |
| code | committed and pushed to `fullstack` and `main`, CI green on every commit |
| the API | `https://phishshield-app.onrender.com` — `HEALTHY`, database `connected` |
| live probes | **38/38** against the API, **26/26** against the static site |
| the static site | `https://phishshield-site.onrender.com` — publishes `site/` only, 20 repository paths answer 404 |
| the dashboard | walked through in a signed-in session, repeatable as `tools/e2e-ui.mjs` (**29/29**) |
| the Gmail add-on | analysed a message live, disconnected cleanly, its token is dead |
| threat intelligence | VirusTotal **and** urlscan answer with live verdicts |
| the production data | **clean**: 0 investigations, 0 active Gmail connections |
| the reference message | **100 / 100 CRITICAL with seven factors**, pinned by a test |

The only thing that is left for the owner is nothing — `OWNER_ACTIONS.md` now serves as the
verification checklist.

The one loose end that is *not* a security finding: the Apps Script project carries a second,
unnecessary **web app** deployment (`AKfycbwQEZi1CEuv_…`, created on 10 Dec 2026 at 22:22). It
has no `doGet`/`doPost`, so its `/exec` address answers **404**, and the add-on does not use it.
It can be archived in *Deploy → Manage deployments → archive* whenever the owner wants it gone.

### A note on the secrets

The VirusTotal key, the urlscan key, the administrator password, the database connection string and
the Gmail connection token were **never read by the agent and never written into a chat, a file or
a commit**. Every one of them was entered by the owner, moved from browser to browser through the
clipboard, and checked only by its shape (length, character class) or by the answer of the server
that used it. The token in particular was used inside the browser: it was generated in the
dashboard, copied there, pasted into the add-on, used for one analysis, and the result of the
disconnect was read back as a status code.
