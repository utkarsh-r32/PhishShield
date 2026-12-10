# Owner actions

Everything that is left needs an account, a credential or a setting of a dashboard — none of it can
be done from the repository. Nothing below asks you to paste a secret into a chat.

All the code work is finished, committed and pushed. The CI is green, the deployment is healthy and
the audit report is complete. **Two** items are the remainder; the other two of the original four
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

## 1. Render — the two threat-intelligence keys

The rows `VIRUSTOTAL_API_KEY` and `URLSCAN_API_KEY` exist in the environment of the web service and
are empty. Until they are filled, the Intel tab honestly reports `NOT_CONFIGURED`.

> Render dashboard → **phishshield-fullstack** → **Environment** → paste the two keys → **Save**

The keys are free: create an account at [virustotal.com](https://www.virustotal.com/gui/my-apikey)
and at [urlscan.io](https://urlscan.io/user/signup/) and take the API key from the account page.
Paste them into Render yourself — never into a chat, a file in the repository or a commit.

**How to check it afterwards:** sign in to the dashboard, open the **Intel** tab, look up
`example.com`. The result has to carry the verdicts of VirusTotal and URLScan instead of
`NOT_CONFIGURED`. The server answers `LIVE_API_SUCCESS` for a real domain when both keys are in
place.

---

## 2. Google Apps Script — run the add-on once in Gmail

**The code side of this step is already done.** The `Code.gs` in the Apps Script editor is
byte-for-byte the repository file (both 28 829 bytes, same hash — checked in the browser against
`raw.githubusercontent.com/…/main/gmail-addon/Code.gs`), and the add-on runs from the **test
deployment** `AKfycbyXLHxOGLpvjg7-Zt5AyOVJhhXcU4DOMD8yB1861Y0`, which is set to **“Test latest
code”** — a test deployment always runs the current source, so **no new version has to be cut**.

What is missing is the **live run**: the add-on has not been executed since the audit
(the execution log ends on 8 Dec 2026, 23:47). The last check of the live flow therefore still
refers to the old add-on.

> 1. Open Gmail in the browser where the add-on is installed (the Google account of the Apps Script
>    project), open any message and run **PhishShield** from the add-on.
> 2. Paste a **fresh** connection token into the add-on's *PhishShield Connection Token* field.
>    The token comes from the dashboard: **Connect Gmail** on the *Gmail Integration* card, then
>    **Copy**. It is shown exactly once and goes browser → clipboard → add-on, never into a chat.
> 3. Run **ANALYZE WITH PHISHSHIELD** on the message.
> 4. Run **Disconnect** in the add-on.

**How to check it afterwards:** after *Disconnect*, the dashboard has to show **0 active
connections** and the token has to be dead. The deployed add-on calls
`POST /api/integrations/gmail/disconnect` with its Bearer token; that call answers **200** against
the live server and revokes exactly that one connection (both proved against production). A token
that was revoked in the dashboard has to make the add-on fail with a 401.

**Note:** the Apps Script project also has a *web app* deployment (`AKfycbwQEZi1CEuv_…`, created on
10 Dec 2026 at 22:22). It is of no use to the add-on — the project has no `doGet`/`doPost`, so its
`/exec` address answers **404** — and it can be deleted in *Deploy → Manage deployments → archive*
if it should not stay.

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
| The Gmail add-on source | correct; the deployment is action 2 |
| The audit report | `AUDIT_REPORT.md`, findings F-01 … F-25 |
| The reference phishing message | **100 / CRITICAL / seven factors**, pinned by a test |
| The production data | **clean**: 0 investigations, 0 active Gmail tokens |
