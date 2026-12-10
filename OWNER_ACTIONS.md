# Owner actions

Everything that is left needs an account, a credential or a setting of a dashboard — none of it can
be done from the repository. Nothing below asks you to paste a secret into a chat.

All the code work is finished, committed and pushed. The CI is green, the deployment is healthy and
the audit report is complete. These four items are the remainder.

---

## 1. Render — point the static site at `site/`

The project has a **second Render service** (a static site, `https://phishshield-ajq8.onrender.com`)
whose publish path is still the **repository root**. It therefore serves `server.js`, the database
schema, the test suite, the add-on source and the audit report as static files.

> Render dashboard → **PhishShield** (the *static* service, not `phishshield-fullstack`) →
> **Settings** → **Publish Path** → `site` → **Save**

The landing page is already in the repository (`site/index.html`), it has no script at all, and CI
keeps it that way.

**How to check it afterwards** (from the project folder):

```bash
node tools/probe-static-site.mjs
```

It has to report `19 passed, 0 failed`. Before the change it reports 15 failures, because the
repository is still being served.

---

## 2. Render — the two threat-intelligence keys

The rows `VIRUSTOTAL_API_KEY` and `URLSCAN_API_KEY` exist in the environment of the web service and
are empty. Until they are filled, the Intel tab honestly reports `NOT_CONFIGURED`.

> Render dashboard → **phishshield-fullstack** → **Environment** → paste the two keys → **Save**

The keys are free: create an account at [virustotal.com](https://www.virustotal.com/gui/my-apikey)
and at [urlscan.io](https://urlscan.io/user/signup/) and take the API key from the account page.
Paste them into Render yourself — never into a chat, a file in the repository or a commit.

**How to check it afterwards:** sign in to the dashboard, open the **Intel** tab, look up
`example.com`. The result has to carry the verdicts of VirusTotal and URLScan instead of
`NOT_CONFIGURED`.

---

## 3. Google Apps Script — redeploy the Gmail add-on

The source in `gmail-addon/Code.gs` is correct (the simulation of the current file passes 21/21), but
the **deployed** Apps Script project still runs the old version: it does not forward the raw message
and its disconnect does not revoke the token. That is why two lines of the original audit harness
are still open.

> 1. Open <https://script.google.com/d/1IHJmuPGlUZWOyyTowuMBYo8JmvrcxEi8NQJSP5EcTbgwVCiRDrx2ixJp/edit>
>    and sign in with the Gmail account (`ur0185@srmist.edu.in`).
> 2. Replace the content of `Code.gs` with the content of `gmail-addon/Code.gs` from this
>    repository, and save.
> 3. **Deploy → Manage deployments → edit (`AKfycbyXLHxOGLpvjg7-Zt5AyOVJhhXcU4DOMD8yB1861Y0`) →
>    Version: New version → Deploy.**
> 4. Open Gmail, open any message, run PhishShield from the add-on, paste a **fresh** connection
>    token (create it in the dashboard under *Gmail Integration* → **Connect Gmail**), analyse the
>    message, then use **Disconnect** in the add-on.

**How to check it afterwards:** after *Disconnect* in the add-on, the dashboard has to show **0
active connections**, and the add-on has to report that the connection is gone. A token that was
revoked in the dashboard has to make the add-on fail with a 401.

---

## 4. PhishShield — sign in on the deployment

Everything else is verified against the live service except the screens that need a session. The
dashboard is at <https://phishshield-app.onrender.com>.

Sign in with the administrator account (`ADMIN_EMAIL` / `ADMIN_PASSWORD` in the Render environment).
The password is never typed into a chat — it goes straight to the server over HTTPS.

**How to check it afterwards** — these are the screens that are still unverified against the live
build:

| Screen | What has to happen |
| --- | --- |
| Analysis | Analyse the reference message below → **CRITICAL**, **100/100**, **seven** factors |
| History | The investigation appears in the list and can be deleted again |
| Intel | The lookup answers; it says `NOT_CONFIGURED` until action 2 is done |
| Admin Center | The real accounts are listed; a new analyst can be created |
| Gmail Integration | The number of active connection tokens is the real one |
| Report | The PDF download works |

The reference message — copy it into the analysis screen, or save it as `phishing-sample.eml` and
upload it:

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

The production database still holds a few investigation rows from the audit probes. They can be
deleted through the API (`DELETE /api/investigations/:id`) once you are signed in, and I can do that
for you afterwards.

---

## Status of everything else

| Item | State |
| --- | --- |
| Batches A+F, B+D, C, E | **applied**, committed and pushed to `fullstack` and `main` |
| GitHub Actions | **green** on every commit since `277acb0` |
| The deployment | **HEALTHY**, database connected |
| Live probes against the deployment | **38/38** pass |
| The static landing page | in the repository; the publish path is action 1 |
| The Gmail add-on source | correct; the deployment is action 3 |
| The audit report | `AUDIT_REPORT.md`, findings F-01 … F-25 |
| The reference phishing message | **100 / CRITICAL / seven factors**, pinned by a test |
