'use strict';
/*
 * DSA Sprint Tracker — zero-dependency backend.
 * Built only on Node's standard library: node:http, node:sqlite, node:crypto.
 *   - Multi-user accounts (register / login / logout) with scrypt-hashed passwords
 *   - Per-user progress stored in SQLite and auto-saved from the browser
 *   - Cookie sessions persisted in SQLite (survive server restarts)
 *
 * Run:  node server.js     (then open http://localhost:3000)
 */

// Silence only the "SQLite is experimental" notice; keep every other warning.
const _emitWarning = process.emitWarning.bind(process);
process.emitWarning = (warning, ...rest) => {
  const msg = typeof warning === 'string' ? warning : warning && warning.message;
  if (msg && msg.includes('SQLite is an experimental feature')) return;
  return _emitWarning(warning, ...rest);
};

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');

const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const DATA_DIR = path.join(ROOT, 'data');
const DB_PATH = path.join(DATA_DIR, 'tracker.db');

const SESSION_DAYS = 30;
const SESSION_MS = SESSION_DAYS * 24 * 60 * 60 * 1000;
const MAX_BODY = 4 * 1024 * 1024; // 4 MB cap on request bodies

/* ----------------------------- database ----------------------------- */
fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL;');
db.exec('PRAGMA foreign_keys = ON;');
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    username    TEXT NOT NULL UNIQUE,
    pw_hash     TEXT NOT NULL,
    pw_salt     TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    last_login  TEXT
  );
  CREATE TABLE IF NOT EXISTS user_state (
    user_id     INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    data        TEXT NOT NULL,
    updated_at  TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS sessions (
    token       TEXT PRIMARY KEY,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at  TEXT NOT NULL,
    expires_at  INTEGER NOT NULL
  );
`);

// Prepared statements
const Q = {
  userByName:   db.prepare('SELECT * FROM users WHERE username = ?'),
  userById:     db.prepare('SELECT * FROM users WHERE id = ?'),
  insertUser:   db.prepare('INSERT INTO users (username, pw_hash, pw_salt, created_at) VALUES (?, ?, ?, ?)'),
  touchLogin:   db.prepare('UPDATE users SET last_login = ? WHERE id = ?'),
  updatePassword: db.prepare('UPDATE users SET pw_hash = ?, pw_salt = ? WHERE id = ?'),
  getState:     db.prepare('SELECT data, updated_at FROM user_state WHERE user_id = ?'),
  upsertState:  db.prepare(`INSERT INTO user_state (user_id, data, updated_at) VALUES (?, ?, ?)
                            ON CONFLICT(user_id) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`),
  insertSession: db.prepare('INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)'),
  getSession:   db.prepare('SELECT * FROM sessions WHERE token = ?'),
  delSession:   db.prepare('DELETE FROM sessions WHERE token = ?'),
  pruneSessions: db.prepare('DELETE FROM sessions WHERE expires_at < ?'),
};

// Clear out expired sessions on boot and hourly.
Q.pruneSessions.run(Date.now());
setInterval(() => Q.pruneSessions.run(Date.now()), 60 * 60 * 1000).unref();

/* ----------------------------- auth helpers ----------------------------- */
function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}
function makeUser(username, password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = hashPassword(password, salt);
  const info = Q.insertUser.run(username, hash, salt, new Date().toISOString());
  return Q.userById.get(info.lastInsertRowid);
}
function verifyPassword(user, password) {
  const attempt = hashPassword(password, user.pw_salt);
  const a = Buffer.from(attempt, 'hex');
  const b = Buffer.from(user.pw_hash, 'hex');
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}
function createSession(userId) {
  const token = crypto.randomBytes(32).toString('hex');
  Q.insertSession.run(token, userId, new Date().toISOString(), Date.now() + SESSION_MS);
  return token;
}
function userFromRequest(req) {
  const token = parseCookies(req).sid;
  if (!token) return null;
  const sess = Q.getSession.get(token);
  if (!sess) return null;
  if (sess.expires_at < Date.now()) { Q.delSession.run(token); return null; }
  return Q.userById.get(sess.user_id) || null;
}

/* ----------------------------- http helpers ----------------------------- */
function parseCookies(req) {
  const out = {};
  const header = req.headers.cookie;
  if (!header) return out;
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  }
  return out;
}
function sendJSON(res, status, obj, extraHeaders) {
  const body = JSON.stringify(obj);
  res.writeHead(status, Object.assign({
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': Buffer.byteLength(body),
    'Cache-Control': 'no-store',
  }, extraHeaders || {}));
  res.end(body);
}
function sessionCookie(token) {
  const maxAge = Math.floor(SESSION_MS / 1000);
  return `sid=${token}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${maxAge}`;
}
function clearCookie() {
  return 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0';
}
function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (c) => {
      size += c.length;
      if (size > MAX_BODY) { reject(new Error('payload too large')); req.destroy(); return; }
      chunks.push(c);
    });
    req.on('end', () => {
      if (!chunks.length) return resolve({});
      try { resolve(JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
      catch { reject(new Error('invalid JSON')); }
    });
    req.on('error', reject);
  });
}

const USERNAME_RE = /^[a-zA-Z0-9_.-]{3,32}$/;
function validatePassword(password) {
  if (typeof password !== 'string' || password.length < 1)
    return 'Please enter a password';
  if (password.length > 200)
    return 'Password is too long (max 200 characters)';
  return null;
}
function validateCredentials(username, password) {
  if (typeof username !== 'string' || !USERNAME_RE.test(username))
    return 'Username must be 3–32 chars: letters, numbers, _ . -';
  return validatePassword(password);
}
function publicUser(user) {
  return { username: user.username, createdAt: user.created_at, lastLogin: user.last_login };
}

/* ----------------------------- API routes ----------------------------- */
async function handleApi(req, res, pathname) {
  const method = req.method;

  if (pathname === '/api/register' && method === 'POST') {
    const body = await readBody(req);
    const username = (body.username || '').trim();
    const err = validateCredentials(username, body.password);
    if (err) return sendJSON(res, 400, { error: err });
    if (Q.userByName.get(username)) return sendJSON(res, 409, { error: 'That username is taken' });
    const user = makeUser(username, body.password);
    Q.touchLogin.run(new Date().toISOString(), user.id);
    const token = createSession(user.id);
    return sendJSON(res, 201, { user: publicUser(Q.userById.get(user.id)) }, { 'Set-Cookie': sessionCookie(token) });
  }

  if (pathname === '/api/login' && method === 'POST') {
    const body = await readBody(req);
    const username = (body.username || '').trim();
    const user = Q.userByName.get(username);
    if (!user || !verifyPassword(user, body.password || ''))
      return sendJSON(res, 401, { error: 'Wrong username or password' });
    Q.touchLogin.run(new Date().toISOString(), user.id);
    const token = createSession(user.id);
    return sendJSON(res, 200, { user: publicUser(Q.userById.get(user.id)) }, { 'Set-Cookie': sessionCookie(token) });
  }

  if (pathname === '/api/reset-password' && method === 'POST') {
    // Local-only convenience reset: this app runs on your own machine, so anyone with
    // access to it can already read the database. Do NOT expose this server publicly.
    const body = await readBody(req);
    const username = (body.username || '').trim();
    const pwErr = validatePassword(body.newPassword);
    if (pwErr) return sendJSON(res, 400, { error: pwErr });
    const user = Q.userByName.get(username);
    if (!user) return sendJSON(res, 404, { error: 'No account with that username' });
    const salt = crypto.randomBytes(16).toString('hex');
    Q.updatePassword.run(hashPassword(body.newPassword, salt), salt, user.id);
    Q.touchLogin.run(new Date().toISOString(), user.id);
    const token = createSession(user.id);
    return sendJSON(res, 200, { user: publicUser(Q.userById.get(user.id)) }, { 'Set-Cookie': sessionCookie(token) });
  }

  if (pathname === '/api/logout' && method === 'POST') {
    const token = parseCookies(req).sid;
    if (token) Q.delSession.run(token);
    return sendJSON(res, 200, { ok: true }, { 'Set-Cookie': clearCookie() });
  }

  if (pathname === '/api/me' && method === 'GET') {
    const user = userFromRequest(req);
    if (!user) return sendJSON(res, 401, { error: 'Not signed in' });
    return sendJSON(res, 200, { user: publicUser(user) });
  }

  if (pathname === '/api/state') {
    const user = userFromRequest(req);
    if (!user) return sendJSON(res, 401, { error: 'Not signed in' });

    if (method === 'GET') {
      const row = Q.getState.get(user.id);
      return sendJSON(res, 200, {
        state: row ? JSON.parse(row.data) : null,
        updatedAt: row ? row.updated_at : null,
      });
    }
    if (method === 'PUT' || method === 'POST') {
      const body = await readBody(req);
      if (!body || typeof body.state !== 'object' || body.state === null)
        return sendJSON(res, 400, { error: 'Expected { state: {...} }' });
      const now = new Date().toISOString();
      Q.upsertState.run(user.id, JSON.stringify(body.state), now);
      return sendJSON(res, 200, { ok: true, updatedAt: now });
    }
    return sendJSON(res, 405, { error: 'Method not allowed' });
  }

  return sendJSON(res, 404, { error: 'Unknown endpoint' });
}

/* ----------------------------- static files ----------------------------- */
const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.png': 'image/png',
  '.woff2': 'font/woff2',
};
function serveStatic(req, res, pathname) {
  let rel = decodeURIComponent(pathname);
  if (rel === '/' || rel === '') rel = '/index.html';
  const filePath = path.join(PUBLIC_DIR, path.normalize(rel));
  // Block path traversal outside public/
  if (!filePath.startsWith(PUBLIC_DIR)) {
    res.writeHead(403); res.end('Forbidden'); return;
  }
  fs.readFile(filePath, (err, data) => {
    if (err) {
      res.writeHead(404, { 'Content-Type': 'text/plain' });
      res.end('Not found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Content-Length': data.length,
    });
    res.end(data);
  });
}

/* ----------------------------- server ----------------------------- */
const server = http.createServer(async (req, res) => {
  const pathname = req.url.split('?')[0];
  try {
    if (pathname.startsWith('/api/')) {
      await handleApi(req, res, pathname);
    } else if (req.method === 'GET' || req.method === 'HEAD') {
      serveStatic(req, res, pathname);
    } else {
      sendJSON(res, 405, { error: 'Method not allowed' });
    }
  } catch (e) {
    const status = /too large/.test(e.message) ? 413 : /invalid JSON/.test(e.message) ? 400 : 500;
    if (!res.headersSent) sendJSON(res, status, { error: e.message || 'Server error' });
    else res.end();
  }
});

server.listen(PORT, () => {
  console.log(`\n  DSA Sprint Tracker running →  http://localhost:${PORT}`);
  console.log(`  Database: ${DB_PATH}`);
  console.log(`  Press Ctrl+C to stop.\n`);
});
