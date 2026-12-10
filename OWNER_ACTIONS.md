# Owner actions

Everything that is left needs an account, a credential or a setting of a dashboard — none of it can
be done from the repository. Nothing below asks you to paste a secret into a chat.

All the code work is finished, committed and pushed. The CI is green, the deployment is healthy and
the audit report is complete. **One** item is the remainder; the other three of the original four
are done and documented below.

---

## Done — the static site publishes `site/` only

The old static service (`https://phishshield-ajq8.onrender.com`) published the whole repository as
static files. It could not be repaired in place, because Render's static site keeps every object it
has ever published, and its object store has no purge. The service was therefore **replaced**:

| | |
| --- | --- |
| new service | `PhishShield Site` (`srv-dcdasn0m7kps73b3sk0g`) |
| publish directory | `site` (branch `main`, no root directory, no build command) |
| address | **https://phishshield-site.onrender.com** |
| old service | **deleted** — the old address answers 404 for every path |

**How to check it** (from the project folder):

```bash
node tools/probe-static-site.mjs
```

It reports `26 passed, 0 failed`: the landing page and its logo are served, and 20 paths of the
repository (`/server.js`, `/package.json`, `/db/schema.sql`, `/tests/api.test.js`,
`/AUDIT_REPORT.md`, `/node_modules/…`, `/.env`, …) answer 404.

## Done — the live dashboard was signed in and walked through

The screens that need a session were verified against the live deployment
(`https://phishshield-app.onrender.com`) in a signed-in browser session:

| Screen | Result |
| --- | --- |
| Sign-in | the console appears, the session is established |
| Analysis | the reference message → **100 / 100**, **CRITICAL**, **seven** factors |
| Investigations | the investigation is listed as `100 (CRITICAL)` and can be deleted again |
| Report | the PDF is produced (`application/pdf`, 10 435 bytes) and offered as a download |
| Threat Intel | both sources answer honestly with `NOT_CONFIGURED` — see action 1 below |
| Admin Center | the real accounts are listed with their roles |
| Gmail Integration | the real number of active tokens (0 after the cleanup) |
| Console / network | 0 console errors, 0 requests to a third party origin |

The same walk-through is now a repeatable check: `node tools/e2e-ui.mjs` drives the dashboard through
the Chrome DevTools Protocol and reports **29 of 29** — including the role separation (an analyst
does not see the Admin Center and is refused by `/api/admin/users` with 403).

The production database was cleaned afterwards: **0 investigations, 0 active Gmail tokens**.

---

## 1. Render — the urlscan.io API key (the last open step)

The row `VIRUSTOTAL_API_KEY` is **done**: the Intel route answers `LIVE_API_SUCCESS` with the real
VirusTotal verdicts for `example.com` (60 harmless, 0 malicious, 32 undetected across all 90
engines).

The row `URLSCAN_API_KEY` is **not**: urlscan answers

```
urlscan -> API_ERROR   Invalid API key format
```

The server side is proven — the environment variable is read, sent to urlscan and the answer is
passed through unchanged — and the value is not a whitespace problem either (the server now trims
the key before it is sent). **The value that is stored there simply is not a urlscan key.**

urlscan.io issues the key as a **UUID**, on *Settings & API* (button *New API key*). A key without
its dashes, a key of another provider or a placeholder is refused with exactly this error.

> Render dashboard → **phishshield-app** → **Environment** → **Edit** → paste the urlscan key into
> the `URLSCAN_API_KEY` row → **Save, rebuild, and deploy**

The dashboard is open on that page. Paste the key yourself — never into a chat, a file in the
repository or a commit.

**How to check it afterwards:** open the **Intel** tab, look up `example.com`. The result has to
carry the verdicts of VirusTotal **and** URLScan; the server answers `LIVE_API_SUCCESS` for a real
domain when both keys are in place.

---

## Done — the Gmail add-on, run live in Gmail

The code side was done before (the `Code.gs` in the Apps Script editor is byte-for-byte the
repository file — 28 829 bytes, same hash — and the add-on runs from the test deployment
`AKfycbyXLHxOGLpvjg7-Zt5AyOVJhhXcU4DOMD8yB1861Y0`, which is set to **“Test latest code”**).

The live run was executed afterwards, in Gmail, against the live deployment:

| Step | Result |
| --- | --- |
| the home card | **✓ CONNECTED** |
| a message was opened | the contextual card appeared: **ANALYZE WITH PHISHSHIELD** |
| the analysis | the add-on rendered the result card: **SAFE**, **20 / 100**, key finding *“From & Return-Path Domain Mismatch”*, *VIEW FULL INVESTIGATION* |
| **DISCONNECT PHISHSHIELD** | the panel went back to **CONNECT YOUR ACCOUNT**, the token was cleared from the add-on |
| the server | exactly that connection was revoked, `activeCount` **1 → 0** |
| the same token afterwards | `POST /api/v1/analyze-gmail` → **401** — the token is dead |

That is F-04 in full: the add-on's disconnect revokes **only its own connection** and the token
becomes unusable. The token went browser → clipboard → add-on and never entered a chat, a file or
a commit. The production database was cleaned afterwards: **0 investigations, 0 active Gmail
connections**.

**Note:** the Apps Script project also has a *web app* deployment (`AKfycbwQEZi1CEuv_…`, created on
10 Dec 2026 at 22:22). It is of no use to the add-on — the project has no `doGet`/`doPost`, so its
`/exec` address answers **404** — and it can be deleted in *Deploy → Manage deployments → archive*
if it should not stay.

---

---

## The reference message

The expectation of the live check — copy it into the analysis screen, or save it as
`phishing-sample.eml` and upload it:

```
From: "UR Bank Security" <security-alert@ur-bank-secure-login.com>
Reply-To: "UR Bank Verification" <support@ur-bank-helpdesk.xyz>
Return-Path: <bounce@ur-bank-secure-login.com>
To: customer@urbank.com
Subject: URGENT: Verify Your UR BANK Account - Action Required
Date: Thu, 10 Dec 2026 09:00:00 +0000
Authentication-Results: mx.urbank.com; spf=fail smtp.mailfrom=ur-bank-secure-login.com; dkim=fail header.d=urbank.com; dmarc=fail header.from=ur-bank-secure-login.com
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"

Dear Valued Customer,

We have detected suspicious activity on your account. To avoid suspension, you MUST verify your identity within 24 hours.

Click here to verify your account immediately: http://ur-bank-verify.secure-login-check.top/authenticate?customer=12345

Failure to comply will result in permanent account closure.

Regards,
UR Bank Security Team
```

It has to produce exactly these seven factors:

| Points | Category | Factor |
| --- | --- | --- |
| 15 | Header Mismatch | Reply-To Address Mismatch |
| 20 | Authentication | SPF Authentication Failed |
| 15 | Authentication | DKIM Signature Failed |
| 20 | Authentication | DMARC Alignment Failed |
| 25 | Suspicious Links | Phishing Keyword in Link Hostname |
| 15 | Suspicious Links | High-Risk Top-Level Domain |
| 20 | Content Analysis | Urgent & Pressure Language Triggered |

The expectation is pinned by a test (`the reference phishing message is CRITICAL with seven
factors` in `tests/analysis.test.js`), so it cannot drift away from the code.

---

## Status of everything else

| Item | State |
| --- | --- |
| Batches A+F, B+D, C, E | **applied**, committed and pushed to `fullstack` and `main` |
| GitHub Actions | **green** on every commit since `277acb0` |
| The deployment | **HEALTHY**, database connected |
| Live probes against the deployment | **38/38** pass |
| The static landing page | **live** at `https://phishshield-site.onrender.com`, publishes `site/` only, **26/26** |
| The live dashboard | **verified** in a signed-in session, repeatable as `tools/e2e-ui.mjs` (**29/29**) |
| The Gmail add-on source | correct, and **run live in Gmail**: analysis 20/100 SAFE, then **Disconnect** → the connection was revoked, `activeCount` 1 → 0, the token answers **401** |
| The Apps Script project | inspected in a signed-in Google session: the source is byte-for-byte the repository file, the add-on runs from the test deployment `AKfycby…` (“Test latest code”) |
| The threat-intelligence keys | VirusTotal **live** (`LIVE_API_SUCCESS`, real verdicts); urlscan refuses the value that is stored there → action 1 |
| The API keys are trimmed | `lib/api-keys.js` — a pasted key keeps its value but loses the whitespace; a whitespace-only key counts as *not configured* (4 unit tests + 1 integration test) |
| The audit report | `AUDIT_REPORT.md`, findings F-01 … F-25 |
| The reference phishing message | **100 / CRITICAL / seven factors**, pinned by a test |
| The production data | **clean**: 0 investigations, 0 active Gmail tokens |
