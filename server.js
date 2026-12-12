require('dotenv').config();
const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const cookieParser = require('cookie-parser');
const multer = require('multer');
const { simpleParser } = require('mailparser');
const { Pool } = require('pg');
const helmet = require('helmet');
const { OAuth2Client } = require('google-auth-library');
const googleClientId = (process.env.GOOGLE_CLIENT_ID || '').trim();
const googleClient = googleClientId ? new OAuth2Client(googleClientId) : null;
const googleSources = path => googleClient ? ['https://accounts.google.com/gsi/' + path] : [];
const rateLimit = require('express-rate-limit');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const HOST = '0.0.0.0';
const NODE_ENV = process.env.NODE_ENV || 'development';
const COOKIE_SECURE = process.env.COOKIE_SECURE === 'true';

/*
 * The signing secret must never be a well known constant: anybody who knows
 * it can mint a session for any account. In production a missing secret is
 * fatal, in development an ephemeral one is generated so that a forgotten
 * configuration cannot be exploited either.
 */
const JWT_SECRET = resolveJwtSecret();

function resolveJwtSecret() {
  const configured = String(process.env.JWT_SECRET || '').trim();

  if (configured) {
    if (configured.length < 16) {
      throw new Error('JWT_SECRET must be at least 16 characters long');
    }
    return configured;
  }

  if (NODE_ENV === 'production') {
    throw new Error('JWT_SECRET must be configured in production');
  }

  const ephemeral = crypto.randomBytes(32).toString('hex');
  console.warn(
    'JWT_SECRET is not set: an ephemeral development secret was generated. ' +
    'All sessions end when the server restarts.'
  );
  return ephemeral;
}

const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_URL && NODE_ENV === 'production' ? { rejectUnauthorized: false } : false
});

const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: 10 * 1024 * 1024, files: 1 }
});

app.set('trust proxy', 1);
// Only enable Google Identity Services resources and popup support when configured.
app.use(helmet({
  crossOriginOpenerPolicy: { policy: googleClient ? 'same-origin-allow-popups' : 'same-origin' },
  crossOriginResourcePolicy: { policy: 'same-origin' },
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: [
        "'self'",
        "'unsafe-inline'",
        ...googleSources('client')
      ],
      styleSrc: [
        "'self'",
        "'unsafe-inline'",
        ...googleSources('style')
      ],
      fontSrc: [
        "'self'",
        'data:'
      ],
      imgSrc: ["'self'", 'data:', 'blob:'],
      connectSrc: ["'self'", ...googleSources('')],
      frameSrc: ["'self'", ...googleSources('')],
      objectSrc: ["'none'"],
      baseUri: ["'self'"],
      formAction: ["'self'"]
    }
  }
}));
// The Gmail add-on may forward the full raw message (headers + attachments),
// which is larger than the default JSON limit. This parser has to run
// before the global one so the body is parsed with the larger limit.
app.use('/api/v1/analyze-gmail', express.json({ limit: '10mb' }));
app.use(express.json({ limit: '1mb' }));
app.use(cookieParser());

/*
 * A request whose content type is not JSON has no body object at all: the
 * parser leaves req.body undefined. The routes read req.body.email, which
 * then threw a TypeError and was reported as a server error (500), although
 * it is a client error. Every request therefore gets a body object, and a
 * request without a JSON body is answered with 400 (F-10).
 */
app.use((req, res, next) => {
  if (!req.body || typeof req.body !== 'object') req.body = {};
  next();
});

/*
 * The limits can be raised for a deployment that sits behind another rate
 * limiter, and raised for the test suite.
 */
const API_RATE_LIMIT = Number(process.env.RATE_LIMIT_MAX || 120);
const AUTH_RATE_LIMIT = Number(process.env.AUTH_RATE_LIMIT_MAX || 20);

const apiLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: API_RATE_LIMIT, standardHeaders: 'draft-8', legacyHeaders: false });
const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: AUTH_RATE_LIMIT, standardHeaders: 'draft-8', legacyHeaders: false });
app.use('/api/', apiLimiter);

function hash(buffer, algorithm) { return crypto.createHash(algorithm).update(buffer).digest('hex'); }
function sha256(buffer) { return hash(buffer, 'sha256'); }
function sha1(buffer) { return hash(buffer, 'sha1'); }
function md5(buffer) { return hash(buffer, 'md5'); }

function signToken(user, sessionVersion) {
  return jwt.sign(
    {
      sub: user.id,
      email: user.email,
      role: user.role,
      name: user.name,
      // The session version lets a logout invalidate every token that was
      // issued for the account before it.
      sv: Number(sessionVersion || 0)
    },
    JWT_SECRET,
    { expiresIn: '8h' }
  );
}

function setAuthCookie(res, token) {
  res.cookie('phishshield_token', token, {
    httpOnly: true, secure: COOKIE_SECURE, sameSite: 'lax',
    maxAge: 8 * 60 * 60 * 1000, path: '/'
  });
}

/*
 * Every request re-reads the account from the database, so that a logout, a
 * deactivation or a role change takes effect immediately instead of when the
 * token happens to expire.
 */
async function authRequired(req, res, next) {
  try {
    const token = req.cookies.phishshield_token;
    if (!token) return res.status(401).json({ error: 'Authentication required' });

    let payload;
    try {
      payload = jwt.verify(token, JWT_SECRET);
    } catch {
      return res.status(401).json({ error: 'Invalid or expired session' });
    }

    if (!process.env.DATABASE_URL) {
      return res.status(503).json({ error: 'Authentication is unavailable while the database is offline' });
    }

    const { rows } = await pool.query(
      'SELECT id,name,email,role,is_active,session_version FROM users WHERE id=$1',
      [payload.sub]
    );

    const user = rows[0];

    if (!user) {
      return res.status(401).json({ error: 'Account no longer exists' });
    }

    if (!user.is_active) {
      return res.status(401).json({ error: 'This account has been deactivated' });
    }

    if (Number(payload.sv || 0) !== Number(user.session_version)) {
      return res.status(401).json({ error: 'Session was revoked, please sign in again' });
    }

    req.user = {
      sub: user.id,
      email: user.email,
      name: user.name,
      role: user.role,
      sessionVersion: user.session_version
    };

    next();
  } catch (e) {
    console.error('Authentication error:', e);
    return res.status(500).json({ error: 'Authentication failed' });
  }
}

function adminRequired(req, res, next) {
  if (req.user?.role !== 'ADMIN') return res.status(403).json({ error: 'Administrator role required' });
  next();
}

async function audit(userId, action, req, metadata = {}) {
  try {
    await pool.query(
      'INSERT INTO audit_logs (user_id, action, ip_address, metadata) VALUES ($1,$2,$3,$4)',
      [userId || null, action, req.ip || null, metadata]
    );
  } catch (e) { console.error('Audit log error:', e.message); }
}

// ============================================================
// Email analysis (lib/analysis.js)
// ============================================================

// The analysis logic lives in its own module so it can be unit tested
// without booting the API and so it is never reachable over HTTP.
const {
  analyzeParsedEmail,
  buildRawEmailFromFields
} = require('./lib/analysis.js');

// The threat intelligence keys come from the environment and are usually
// pasted by hand, so they are normalised before they reach a provider.
const { normalizeApiKey } = require('./lib/api-keys.js');

async function ensureDatabase() {
  if (!process.env.DATABASE_URL) {
    console.warn('DATABASE_URL is not set. PostgreSQL features are unavailable.');
    return;
  }
  const schema = fs.readFileSync(path.join(__dirname, 'db', 'schema.sql'), 'utf8');
  await pool.query(schema);

  const adminEmail = process.env.ADMIN_EMAIL;
  const adminPassword = process.env.ADMIN_PASSWORD;
  if (adminEmail && adminPassword) {
    const exists = await pool.query('SELECT id FROM users WHERE email=$1', [adminEmail.toLowerCase()]);
    if (!exists.rowCount) {
      const passwordHash = await bcrypt.hash(adminPassword, 12);
      await pool.query(
        'INSERT INTO users (id,name,email,password_hash,role) VALUES ($1,$2,$3,$4,$5)',
        [crypto.randomUUID(), 'PhishShield Administrator', adminEmail.toLowerCase(), passwordHash, 'ADMIN']
      );
      console.log('Created admin account: ' + adminEmail);
    }
  }
}

app.get('/health', async (req, res) => {
  /*
   * The service is only healthy when the database is reachable. Reporting
   * HEALTHY without a database sent traffic to an API that cannot do
   * anything (F-11).
   */
  let database = 'not-configured';
  if (process.env.DATABASE_URL) {
    try { await pool.query('SELECT 1'); database = 'connected'; }
    catch { database = 'error'; }
  }

  const healthy = database === 'connected';

  res.status(healthy ? 200 : 503).json({
    status: healthy ? 'HEALTHY' : 'DEGRADED',
    database,
    timestamp: new Date().toISOString()
  });
});

async function finishLogin(req, res, account, method) {
  const { id, name, email, role, session_version } = account;
  await pool.query('UPDATE users SET last_login_at=NOW() WHERE id=$1', [id]);
  await audit(id, 'LOGIN', req, { method });
  const user = { id, name, email, role };
  setAuthCookie(res, signToken(user, session_version || 0));
  res.json({ user });
}

app.get('/api/auth/google/config', (req, res) => {
  res.set('Cache-Control', 'no-store').json({ clientId: googleClientId });
});

app.post('/api/auth/google', authLimiter, async (req, res) => {
  if (!googleClient) return res.status(503).json({ error: 'Google sign-in is unavailable.' });
  // Only the same-origin dashboard can send this JSON request with a custom header.
  if (!req.is('application/json') || req.get('X-PhishShield-Login') !== 'google' ||
      (req.get('Sec-Fetch-Site') && req.get('Sec-Fetch-Site') !== 'same-origin')) {
    return res.status(403).json({ error: 'Start Google sign-in from PhishShield.' });
  }
  const { credential } = req.body;
  if (typeof credential !== 'string' || !credential || credential.length > 8192) {
    return res.status(400).json({ error: 'A Google ID token is required.' });
  }
  let profile;
  try {
    const ticket = await googleClient.verifyIdToken({ idToken: credential, audience: googleClientId });
    profile = ticket.getPayload();
  } catch {
    return res.status(401).json({ error: 'Google sign-in could not be verified. Please try again.' });
  }
  const email = String(profile?.email || '').trim().toLowerCase();
  if (!profile?.sub || profile.email_verified !== true || !email ||
      (!email.endsWith('@gmail.com') && !profile.hd)) {
    return res.status(403).json({ error: 'Use a verified Gmail or Google Workspace account.' });
  }
  try {
    // One atomic signup or login. Never replace an existing role, password or linked identity.
    const name = Array.from(String(profile.name || '').trim() || email.split('@')[0]).slice(0, 120).join('');
    const newId = crypto.randomUUID();
    const { rows } = await pool.query(
      `INSERT INTO users (id, name, email, password_hash, role, google_sub)
       VALUES ($1, $2, $3, '!google-only', 'ANALYST', $4)
       ON CONFLICT (email) DO UPDATE SET google_sub = EXCLUDED.google_sub
       WHERE users.is_active AND (users.google_sub IS NULL OR users.google_sub = EXCLUDED.google_sub)
       RETURNING id, name, email, role, session_version`,
      [newId, name, email, profile.sub]
    );
    if (!rows.length) return res.status(403).json({ error: 'Use the Google account matching your active PhishShield account.' });
    if (rows[0].id === newId) await audit(newId, 'SIGNUP', req, { method: 'google' });
    await finishLogin(req, res, rows[0], 'google');
  } catch (error) {
    if (error.code === '23505') return res.status(403).json({ error: 'This Google account is already linked.' });
    console.error('Google login database error', error.code);
    res.status(503).json({ error: 'Sign-in is temporarily unavailable.' });
  }
});

app.post('/api/auth/login', authLimiter, async (req, res) => {
  try {
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    if (!email || !password || !process.env.DATABASE_URL) return res.status(400).json({ error: 'Email, password and database configuration are required.' });
    const { rows } = await pool.query('SELECT * FROM users WHERE email=$1 AND is_active=true', [email]);
    if (!rows[0] || rows[0].password_hash === '!google-only' || !(await bcrypt.compare(password, rows[0].password_hash))) return res.status(401).json({ error: 'Invalid email or password' });
    await finishLogin(req, res, rows[0], 'password');
  } catch (e) {
    console.error(e);
    res.status(500).json({ error: 'Login failed' });
  }
});

app.post('/api/auth/logout', authRequired, async (req, res) => {
  /*
   * The session version is incremented, which invalidates every token that
   * was issued for this account, including tokens that were copied out of
   * the browser.
   */
  await pool.query(
    'UPDATE users SET session_version = session_version + 1 WHERE id=$1',
    [req.user.sub]
  );
  await audit(req.user.sub, 'LOGOUT', req);
  res.clearCookie('phishshield_token', { httpOnly: true, secure: COOKIE_SECURE, sameSite: 'lax', path: '/' });
  res.json({ success: true });
});

app.get('/api/auth/me', authRequired, async (req, res) => {
  res.json({ user: { id: req.user.sub, name: req.user.name, email: req.user.email, role: req.user.role } });
});

app.get('/api/investigations', authRequired, async (req, res) => {
  const { rows } = await pool.query(
    'SELECT id,filename,subject,sender,recipient,risk_score,risk_category,result,created_at FROM investigations WHERE user_id=$1 ORDER BY created_at DESC LIMIT 200',
    [req.user.sub]
  );
  res.json({
    investigations: rows.map(r => ({ ...r.result, id: r.id, filename: r.filename, createdAt: r.created_at })),
    retentionDays: RETENTION_DAYS
  });
});

/*
 * Delete one investigation. The owner may delete their own investigations and
 * an administrator may delete any of them (F-14: there was no deletion path
 * at all, so the stored email bodies could only be removed by an administrator
 * with direct database access).
 */
app.delete('/api/investigations/:id', authRequired, async (req, res) => {
  const id = String(req.params.id || '');

  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return res.status(400).json({ error: 'Invalid investigation id' });
  }

  try {
    const { rows } = await pool.query(
      'SELECT id,user_id FROM investigations WHERE id=$1',
      [id]
    );

    const investigation = rows[0];

    if (!investigation) {
      return res.status(404).json({ error: 'Investigation not found' });
    }

    if (investigation.user_id !== req.user.sub && req.user.role !== 'ADMIN') {
      return res.status(403).json({ error: 'This investigation belongs to another account' });
    }

    await pool.query('DELETE FROM investigations WHERE id=$1', [id]);

    await audit(req.user.sub, 'DELETE_INVESTIGATION', req, { investigationId: id });

    res.json({ success: true, id });
  } catch (e) {
    console.error('Delete investigation error:', e);
    res.status(500).json({ error: 'Failed to delete the investigation' });
  }
});

/*
 * Retention: email bodies must not be kept forever. The window is
 * configurable with INVESTIGATION_RETENTION_DAYS (default 90 days).
 */
const RETENTION_DAYS = Number(process.env.INVESTIGATION_RETENTION_DAYS || 90);

async function pruneOldInvestigations() {
  if (!Number.isFinite(RETENTION_DAYS) || RETENTION_DAYS <= 0) return;

  try {
    const { rowCount } = await pool.query(
      "DELETE FROM investigations WHERE created_at < NOW() - ($1::int * INTERVAL '1 day')",
      [RETENTION_DAYS]
    );
    if (rowCount) {
      console.log(
        'Retention: removed ' + rowCount + ' investigation(s) older than ' + RETENTION_DAYS + ' days'
      );
    }
  } catch (e) {
    console.error('Retention cleanup failed:', e.message);
  }
}

async function saveInvestigation(req, result, filename) {
  await pool.query(
    'INSERT INTO investigations (id,user_id,filename,subject,sender,recipient,risk_score,risk_category,result) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)',
    [result.id, req.user.sub, filename, result.headers.subject, result.headers.from, result.headers.to, result.scoring.score, result.scoring.riskCategory, JSON.stringify(result)]
  );
  await audit(req.user.sub, 'ANALYZE_EMAIL', req, { investigationId: result.id, score: result.scoring.score });
}

// ============================================================
// Gmail Add-on Integration
// ============================================================

function generateGmailConnectionToken() {
  return crypto.randomBytes(32).toString('hex');
}

function hashGmailConnectionToken(token) {
  return crypto
    .createHash('sha256')
    .update(token)
    .digest('hex');
}


// Keep connection state and one-time token responses out of caches.
app.use('/api/integrations/gmail', (req, res, next) => {
  res.set('Cache-Control', 'private, no-store');
  next();
});

app.post('/api/integrations/gmail/connect', authRequired, async (req, res) => {
  try {
    const token = generateGmailConnectionToken();
    const tokenHash = hashGmailConnectionToken(token);

    const connectionId = crypto.randomUUID();

    await pool.query(
      `INSERT INTO gmail_connections
       (id, user_id, token_hash)
       VALUES ($1, $2, $3)`,
      [connectionId, req.user.sub, tokenHash]
    );

    await audit(
      req.user.sub,
      'GMAIL_INTEGRATION_CONNECTED',
      req,
      { connectionId }
    );

    res.json({
      success: true,
      connectionId,
      token
    });

  } catch (e) {
    console.error('Gmail connection error:', e);
    res.status(500).json({
      error: 'Failed to create Gmail connection'
    });
  }
});


// Revoke all Gmail connections for the logged-in user.
app.post('/api/integrations/gmail/revoke', authRequired, async (req, res) => {
  try {

    await pool.query(
      `UPDATE gmail_connections
       SET revoked_at = NOW()
       WHERE user_id = $1
       AND revoked_at IS NULL`,
      [req.user.sub]
    );

    await audit(
      req.user.sub,
      'GMAIL_INTEGRATION_REVOKED',
      req
    );

    res.json({
      success: true
    });

  } catch (e) {
    console.error('Gmail revoke error:', e);

    res.status(500).json({
      error: 'Failed to revoke Gmail integration'
    });
  }
});

// Report whether a Gmail connection token is still usable.
// The add-on uses this instead of assuming that a stored token is valid.
app.get('/api/integrations/gmail/status', authenticateGmailConnection, async (req, res) => {
  res.json({
    connected: true,
    email: req.gmailUser.email,
    connectionId: req.gmailUser.connectionId
  });
});

// Revoke only the connection that presented the token. The add-on holds no
// session cookie, so it cannot use the cookie authenticated route above.
app.post('/api/integrations/gmail/disconnect', authenticateGmailConnection, async (req, res) => {
  try {

    await pool.query(
      `UPDATE gmail_connections
       SET revoked_at = NOW()
       WHERE id = $1
       AND revoked_at IS NULL`,
      [req.gmailUser.connectionId]
    );

    await audit(
      req.gmailUser.id,
      'GMAIL_INTEGRATION_DISCONNECTED',
      req,
      { connectionId: req.gmailUser.connectionId }
    );

    res.json({ success: true });

  } catch (e) {
    console.error('Gmail disconnect error:', e);
    res.status(500).json({
      error: 'Failed to revoke Gmail integration'
    });
  }
});


/*
 * Report the Gmail connections of the signed in account.
 *
 * The dashboard has to show whether an add-on is connected. The connection
 * token itself is only ever returned once, when it is created, so the
 * dashboard cannot ask for it (F-03: the card used to show a hard coded
 * state).
 */
app.get('/api/integrations/gmail/connections', authRequired, async (req, res) => {
  try {
    const { rows } = await pool.query(
      `SELECT id, created_at, revoked_at,
              COUNT(*) FILTER (WHERE revoked_at IS NULL) OVER () AS active_count
         FROM gmail_connections
         WHERE user_id = $1
         ORDER BY created_at DESC
         LIMIT 50`,
      [req.user.sub]
    );

    res.json({
      connections: rows.map(r => ({
        id: r.id,
        createdAt: r.created_at,
        revokedAt: r.revoked_at
      })),
      activeCount: Number(rows[0]?.active_count ?? 0)
    });
  } catch (e) {
    console.error('Gmail connections error:', e);
    res.status(500).json({ error: 'Failed to load the Gmail connections' });
  }
});

// Validate a Gmail connection token.
async function authenticateGmailConnection(req, res, next) {

  try {

    const authHeader = String(
      req.headers.authorization || ''
    );

    if (!authHeader.startsWith('Bearer ')) {
      return res.status(401).json({
        error: 'Gmail connection token required'
      });
    }

    const token =
      authHeader.slice('Bearer '.length).trim();

    if (!token || token.length < 40) {
      return res.status(401).json({
        error: 'Invalid Gmail connection token'
      });
    }

    const tokenHash =
      hashGmailConnectionToken(token);

    const { rows } = await pool.query(
      `SELECT
         gc.id AS connection_id,
         gc.user_id,
         u.email,
         u.name,
         u.role
       FROM gmail_connections gc
       JOIN users u ON u.id = gc.user_id
       WHERE gc.token_hash = $1
       AND gc.revoked_at IS NULL
       AND u.is_active = true`,
      [tokenHash]
    );

    if (!rows[0]) {
      return res.status(401).json({
        code: 'GMAIL_TOKEN_REJECTED',
        error: 'Invalid or revoked Gmail connection'
      });
    }

    await pool.query(
      `UPDATE gmail_connections
       SET last_used_at = NOW()
       WHERE id = $1`,
      [rows[0].connection_id]
    );

    req.gmailUser = {
      id: rows[0].user_id,
      email: rows[0].email,
      name: rows[0].name,
      role: rows[0].role,
      connectionId: rows[0].connection_id
    };

    next();

  } catch (e) {

    console.error(
      'Gmail authentication error:',
      e
    );

    res.status(503).json({
      error: 'Gmail status temporarily unavailable. Retry shortly.'
    });
  }
}


// Analyze an email received from the Gmail add-on.
app.post(
  '/api/v1/analyze-gmail',
  authenticateGmailConnection,
  async (req, res) => {

    try {

      /*
       * Preferred path: the add-on forwards the raw RFC 822 message, so the
       * scorer sees the real headers (Return-Path, Reply-To,
       * Authentication-Results) and any attachments.
       */
      const rawInput =
        typeof req.body?.raw === 'string'
          ? req.body.raw
          : '';

      let rawBuffer;

      if (rawInput) {

        if (Buffer.byteLength(rawInput, 'utf8') > 10 * 1024 * 1024) {
          return res.status(413).json({
            error: 'Gmail message is too large to analyze'
          });
        }

        rawBuffer = Buffer.from(rawInput, 'utf8');

      } else {

        /*
         * Fallback: rebuild the message from the individual fields the add-on
         * provides. Every header value is sanitised first, so a crafted field
         * can no longer inject additional headers through CRLF sequences.
         */
        const message =
          req.body?.message || {};

        const from =
          String(message.from || '').trim();

        const to =
          String(message.to || '').trim();

        const cc =
          String(message.cc || '').trim();

        const subject =
          String(message.subject || '').trim();

        const date =
          String(message.date || '').trim();

        const replyTo =
          String(message.replyTo || '').trim();

        const body =
          String(message.body || '');

        if (!from && !subject && !body) {
          return res.status(400).json({
            error: 'No email content was provided'
          });
        }

        const rawEmail = buildRawEmailFromFields({
          from, to, cc, subject, date, replyTo, body
        });

        rawBuffer = Buffer.from(rawEmail, 'utf8');
      }

      const parsed =
        await simpleParser(rawBuffer);

      const result =
        analyzeParsedEmail(
          parsed,
          rawBuffer
        );

      result.filename =
        'gmail-message.eml';

      // Save the investigation under the
      // PhishShield account that owns the connection.
      await pool.query(
        `INSERT INTO investigations
         (id,user_id,filename,subject,sender,recipient,
          risk_score,risk_category,result)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
        [
          result.id,
          req.gmailUser.id,
          result.filename,
          result.headers.subject,
          result.headers.from,
          result.headers.to,
          result.scoring.score,
          result.scoring.riskCategory,
          JSON.stringify(result)
        ]
      );

      await audit(
        req.gmailUser.id,
        'GMAIL_ANALYZE_EMAIL',
        req,
        {
          investigationId: result.id,
          score: result.scoring.score,
          connectionId: req.gmailUser.connectionId
        }
      );

      res.json({
        success: true,
        investigation: result
      });

    } catch (e) {

      console.error(
        'Gmail email analysis error:',
        e
      );

      res.status(400).json({
        error: 'Failed to analyze Gmail message'
      });
    }
  }
);

app.post('/api/v1/analyze-eml', authRequired, upload.single('emailFile'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'emailFile is required' });
    const parsed = await simpleParser(req.file.buffer);
    const result = analyzeParsedEmail(parsed, req.file.buffer);
    result.filename = req.file.originalname;
    await saveInvestigation(req, result, req.file.originalname);
    res.json({ success: true, investigation: result });
  } catch (e) {
    console.error('EML processing error:', e);
    res.status(400).json({ error: 'Failed to parse or analyze the .eml file' });
  }
});

app.post('/api/v1/analyze-text', authRequired, async (req, res) => {
  try {
    const raw = Buffer.from(String(req.body.raw || ''), 'utf8');
    if (!raw.length || raw.length > 10 * 1024 * 1024) return res.status(400).json({ error: 'Email text is empty or exceeds 10MB' });
    const parsed = await simpleParser(raw);
    const result = analyzeParsedEmail(parsed, raw);
    result.filename = 'pasted-email.eml';
    await saveInvestigation(req, result, result.filename);
    res.json({ success: true, investigation: result });
  } catch (e) {
    console.error(e);
    res.status(400).json({ error: 'Failed to parse email text' });
  }
});

app.get('/api/admin/users', authRequired, adminRequired, async (req, res) => {
  const { rows } = await pool.query('SELECT id,name,email,role,is_active,created_at,last_login_at FROM users ORDER BY created_at DESC');
  res.json({ users: rows });
});

/*
 * The deployment files of this installation, served from disk.
 *
 * The dashboard used to show a hand written copy of the Dockerfile and of
 * render.yaml. That copy did not match the repository and contradicted the
 * real deployment (F-03). The files are read at request time, so the screen
 * always shows what actually builds and runs the service.
 */
app.get('/api/admin/deployment-files', authRequired, adminRequired, async (req, res) => {
  const read = async (name) => {
    try {
      return await fs.promises.readFile(path.join(__dirname, name), 'utf8');
    } catch (e) {
      console.error('Could not read ' + name + ':', e.message);
      return null;
    }
  };

  const [dockerfile, renderYaml, packageJson] = await Promise.all([
    read('Dockerfile'),
    read('render.yaml'),
    read('package.json')
  ]);

  let scripts = null;
  if (packageJson) {
    try {
      scripts = JSON.parse(packageJson).scripts || null;
    } catch (e) {
      scripts = null;
    }
  }

  res.json({
    files: [
      { name: 'Dockerfile', content: dockerfile },
      { name: 'render.yaml', content: renderYaml },
      { name: 'package.json', content: packageJson ? JSON.stringify({ name: JSON.parse(packageJson).name, version: JSON.parse(packageJson).version, scripts }, null, 2) : null }
    ]
  });
});

app.post('/api/admin/users', authRequired, adminRequired, async (req, res) => {
  try {
    const name = String(req.body.name || '').trim();
    const email = String(req.body.email || '').trim().toLowerCase();
    const password = String(req.body.password || '');
    const role = req.body.role === 'ADMIN' ? 'ADMIN' : 'ANALYST';
    if (!name || !email || password.length < 10) return res.status(400).json({ error: 'Name, email and a password of at least 10 characters are required.' });
    const passwordHash = await bcrypt.hash(password, 12);
    const user = { id: crypto.randomUUID(), name, email, role };
    await pool.query('INSERT INTO users (id,name,email,password_hash,role) VALUES ($1,$2,$3,$4,$5)', [user.id,name,email,passwordHash,role]);
    await audit(req.user.sub, 'CREATE_USER', req, { createdUserId: user.id, role });
    res.status(201).json({ user });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'A user with that email already exists.' });
    res.status(500).json({ error: 'Failed to create user' });
  }
});

/*
 * Update an account: deactivate or reactivate it, or change its role.
 *
 * Deactivating an account also invalidates its sessions and revokes its
 * Gmail connections, so access is gone immediately and not when the token
 * happens to expire.
 */
app.patch('/api/admin/users/:id', authRequired, adminRequired, async (req, res) => {
  const id = String(req.params.id || '');

  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(id)) {
    return res.status(400).json({ error: 'Invalid user id' });
  }

  const wantsActive = req.body.is_active;
  const wantsRole = req.body.role;

  if (wantsActive !== undefined && typeof wantsActive !== 'boolean') {
    return res.status(400).json({ error: 'is_active must be a boolean' });
  }

  if (wantsRole !== undefined && wantsRole !== 'ADMIN' && wantsRole !== 'ANALYST') {
    return res.status(400).json({ error: 'role must be ADMIN or ANALYST' });
  }

  if (wantsActive === undefined && wantsRole === undefined) {
    return res.status(400).json({ error: 'Nothing to update' });
  }

  try {
    const { rows } = await pool.query(
      'SELECT id,email,role,is_active FROM users WHERE id=$1',
      [id]
    );

    const user = rows[0];

    if (!user) {
      return res.status(404).json({ error: 'User not found' });
    }

    if (user.id === req.user.sub) {
      return res.status(400).json({ error: 'An administrator cannot change their own account here' });
    }

    const isActive = wantsActive === undefined ? user.is_active : wantsActive;
    const role = wantsRole === undefined ? user.role : wantsRole;

    await pool.query(
      'UPDATE users SET is_active=$1, role=$2 WHERE id=$3',
      [isActive, role, id]
    );

    /*
     * A change of permissions invalidates the sessions of that account.
     */
    await pool.query(
      'UPDATE users SET session_version = session_version + 1 WHERE id=$1',
      [id]
    );

    if (!isActive) {
      await pool.query(
        'UPDATE gmail_connections SET revoked_at=NOW() WHERE user_id=$1 AND revoked_at IS NULL',
        [id]
      );
    }

    await audit(req.user.sub, 'UPDATE_USER', req, {
      userId: id,
      isActive,
      role
    });

    res.json({
      success: true,
      user: { id: user.id, email: user.email, role, is_active: isActive }
    });
  } catch (e) {
    console.error('Update user error:', e);
    res.status(500).json({ error: 'Failed to update the user' });
  }
});

/*
 * Normalise the target of a threat intelligence lookup.
 *
 * The old check was `^[a-z0-9.-]+$`, which accepted `-bad-.com` and
 * `a..b.com` and passed them on to the upstream APIs (F-18). A host name is
 * only accepted when every label is a valid DNS label, the name is not
 * longer than 253 characters and the top level domain is alphabetic. A URL is
 * accepted as well; only its host is looked up.
 *
 * Returns the host name, or null when the input cannot be a host name.
 */
function normalizeIntelTarget(input) {
  let value = String(input || '').trim().toLowerCase();
  if (!value) return null;

  if (value.includes('://')) {
    try {
      value = new URL(value).hostname;
    } catch (e) {
      return null;
    }
  } else {
    // Only the host part of "host/path?query#fragment" is looked up.
    value = value.split('/')[0].split('?')[0].split('#')[0];

    // A userinfo part ("user:pass@host") is not part of the host name.
    const at = value.lastIndexOf('@');
    if (at !== -1) value = value.slice(at + 1);

    // A port is not part of the host name either.
    const colon = value.lastIndexOf(':');
    if (colon !== -1 && /^\d+$/.test(value.slice(colon + 1))) value = value.slice(0, colon);
  }

  // A fully qualified name may end in a dot.
  value = value.replace(/\.$/, '');

  if (!value || value.length > 253) return null;

  const labels = value.split('.');
  if (labels.length < 2) return null;

  // A label is 1 to 63 characters, it may contain letters, digits and
  // hyphens, and it may not start or end with a hyphen.
  const labelPattern = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  if (!labels.every(label => labelPattern.test(label))) return null;

  // The top level domain is alphabetic, so an IP address is not accepted.
  if (!/^[a-z]{2,}$/.test(labels[labels.length - 1])) return null;

  return value;
}

app.get('/api/intel/domain', authRequired, async (req, res) => {
  const rawTarget = String(req.query.domain || '').trim();
  const domain = normalizeIntelTarget(rawTarget);
  if (!domain) {
    return res.status(400).json({
      error: 'Enter a valid domain name, for example paypa1-verify-account.com',
      received: rawTarget.slice(0, 100)
    });
  }
  const result = { domain, virustotal: null, urlscan: null };

  // A key that was pasted into a dashboard often carries a trailing newline or a
  // stray space. VirusTotal tolerates that, urlscan does not: it answers
  // "Invalid API key format" for anything that is not exactly a UUID. The keys
  // are therefore trimmed once, and a value that consists only of whitespace
  // counts as "not configured".
  const virustotalKey = normalizeApiKey(process.env.VIRUSTOTAL_API_KEY);
  const urlscanKey = normalizeApiKey(process.env.URLSCAN_API_KEY);

  if (virustotalKey) {
    try {
      const r = await fetch('https://www.virustotal.com/api/v3/domains/' + encodeURIComponent(domain), {
        headers: { 'x-apikey': virustotalKey, accept: 'application/json' }
      });
      result.virustotal = { status: r.ok ? 'LIVE_API_SUCCESS' : 'API_ERROR', data: await r.json() };
    } catch (e) { result.virustotal = { status: 'API_ERROR', error: e.message }; }
  } else result.virustotal = { status: 'NOT_CONFIGURED' };

  if (urlscanKey) {
    try {
      const q = encodeURIComponent('domain:' + domain);
      const r = await fetch('https://urlscan.io/api/v1/search/?q=' + q, {
        headers: { 'API-Key': urlscanKey, accept: 'application/json' }
      });
      result.urlscan = { status: r.ok ? 'LIVE_API_SUCCESS' : 'API_ERROR', data: await r.json() };
    } catch (e) { result.urlscan = { status: 'API_ERROR', error: e.message }; }
  } else result.urlscan = { status: 'NOT_CONFIGURED' };

  await audit(req.user.sub, 'INTEL_LOOKUP', req, { domain });
  res.json(result);
});

// ============================================================
// Static assets
// ============================================================

// Only the files the application actually needs are served. Previously the
// whole project directory was exposed, which published the server source,
// the database schema, the add-on sources and the dependency tree (F-02).
const PUBLIC_FILES = {
  '/': 'index.html',
  '/index.html': 'index.html',
  '/phishshield-logo.png': 'phishshield-logo.png'
};

for (const [route, file] of Object.entries(PUBLIC_FILES)) {
  app.get(route, (req, res) => {
    res.sendFile(path.join(__dirname, file));
  });
}

/*
 * The compiled dashboard and the vendored libraries.
 *
 * They used to be loaded from five CDNs. They are now part of the
 * installation, so the interface no longer depends on a third party host and
 * the content security policy no longer needs a foreign origin (F-16).
 *
 * express.static resolves the paths inside the directory and refuses to
 * leave it, so no file of the project can be reached through this mount.
 */
const ASSET_MAX_AGE = process.env.NODE_ENV === 'production' ? '1h' : 0;

app.use('/assets', express.static(path.join(__dirname, 'assets'), {
  index: false,
  dotfiles: 'deny',
  redirect: false,
  maxAge: ASSET_MAX_AGE,
  setHeaders: (res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
  }
}));

// Single page application fallback, but only for route-like paths. Anything
// that looks like a file (server.js, db/schema.sql, package.json, .env,
// Dockerfile, ...) is a 404, and unknown API routes answer with JSON instead
// of the app shell.
const SPA_ROUTE = /^\/[a-z0-9][a-z0-9-]*(?:\/[a-z0-9][a-z0-9-]*)*\/?$/;

app.get(/.*/, (req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  if (path.extname(req.path) || !SPA_ROUTE.test(req.path)) {
    return res.status(404).type('text/plain').send('Not found');
  }
  return res.sendFile(path.join(__dirname, 'index.html'));
});
app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);

  /*
   * Client errors must not be reported as server errors: a malformed body,
   * an oversized body or an oversized upload are the caller's fault and are
   * answered with 400/413 (F-10).
   */
  if (err.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'Malformed JSON body' });
  }

  if (err.type === 'entity.too.large') {
    return res.status(413).json({ error: 'Request body is too large' });
  }

  if (err.code === 'LIMIT_FILE_SIZE') {
    return res.status(413).json({ error: 'The uploaded file is too large (maximum 10 MB)' });
  }

  if (err.code === 'LIMIT_UNEXPECTED_FILE' || err.code === 'LIMIT_FILE_COUNT') {
    return res.status(400).json({ error: 'Unexpected file field' });
  }

  if (err.type === 'charset.unsupported' || err.type === 'encoding.unsupported') {
    return res.status(400).json({ error: 'Unsupported request encoding' });
  }

  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

ensureDatabase().then(() => {
  pruneOldInvestigations();
  // The retention window is enforced once a day.
  setInterval(pruneOldInvestigations, 24 * 60 * 60 * 1000).unref();
  app.listen(PORT, HOST, () => console.log('PhishShield server listening on ' + HOST + ':' + PORT));
}).catch(err => {
  console.error('Database initialization failed:', err);
  if (NODE_ENV === 'production') process.exit(1);
  app.listen(PORT, HOST, () => console.log('PhishShield server listening on ' + HOST + ':' + PORT + ' without database'));
});
