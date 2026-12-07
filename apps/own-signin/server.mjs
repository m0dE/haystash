// The own-sign-in demo: "the app" of docs/db/README.md, "Your app keeps its own sign-in".
//   HAYSTASH_SERVICE_KEY=… node apps/own-signin/server.mjs     (scripts/own-signin-demo.sh does this)
// Settings: PORT (default 7410; 0 picks a free port), HAYSTASH_URL (default http://127.0.0.1:7400),
// HAYSTASH_SERVICE_KEY (required, never printed).
//
// It is a pretend app server with its own pretend sign-in: pick one of three demo people, no
// password. After that, and only then, it asks Haystash DB for a one-time ticket for that person
// (POST /app/ticket). It also serves the page (public/), the journal's fonts and look, and
// forwards /v1/, /gate/ and /sdk/ to the Haystash DB server, so the browser talks to one origin.
// Nothing else is forwarded, and the browser's cookies never are. It logs no ticket and no key.

import { createServer, request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createServiceClient } from '../../packages/db/server.js';

const PEOPLE = [
  { id: 'demo_ada', name: 'Ada' },
  { id: 'demo_grace', name: 'Grace' },
  { id: 'demo_sam', name: 'Sam' },
];
const COOKIE = 'own_signin_session';
const FORWARDED = ['/v1/', '/gate/', '/sdk/'];
// Hop-by-hop headers (RFC 9110 §7.6.1) are for one connection only; cookies are this app's.
const DROP_UP = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'host', 'cookie']);
const DROP_DOWN = new Set(['connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization', 'proxy-connection', 'te', 'trailer', 'transfer-encoding', 'upgrade', 'set-cookie']);
const CSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'none'";

const key = process.env.HAYSTASH_SERVICE_KEY;
if (!key) {
  console.error('own-signin: set HAYSTASH_SERVICE_KEY (scripts/own-signin-demo.sh does this for a dev server)');
  process.exit(2);
}
const upstream = new URL(process.env.HAYSTASH_URL || 'http://127.0.0.1:7400');
const port = Number(process.env.PORT ?? 7410);
const haystash = createServiceClient(upstream.origin, key);
const sessions = new Map(); // session token -> person; in memory: a restart signs everyone out of the app

const publicFile = name => new URL(`./public/${name}`, import.meta.url);
const journalFile = name => new URL(`../site/demo/${name}`, import.meta.url);
const STATIC = {
  '/': [publicFile('index.html'), 'text/html; charset=utf-8'],
  '/index.html': [publicFile('index.html'), 'text/html; charset=utf-8'],
  '/app.js': [publicFile('app.js'), 'text/javascript; charset=utf-8'],
  '/styles.css': [publicFile('styles.css'), 'text/css; charset=utf-8'],
  // The journal's look and fonts, read from the journal (apps/site/demo) rather than copied.
  '/look/styles.css': [journalFile('styles.css'), 'text/css; charset=utf-8'],
  '/look/icon.svg': [journalFile('icon.svg'), 'image/svg+xml'],
  '/look/fonts/instrument-sans-var.woff2': [journalFile('fonts/instrument-sans-var.woff2'), 'font/woff2'],
  '/look/fonts/jetbrains-mono-var.woff2': [journalFile('fonts/jetbrains-mono-var.woff2'), 'font/woff2'],
};

function send(res, status, body, headers = {}) {
  const json = typeof body !== 'string';
  res.writeHead(status, {
    'content-type': json ? 'application/json' : 'text/plain; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    ...headers,
  });
  res.end(json ? JSON.stringify(body) : body);
}

function sessionOf(req) {
  for (const part of (req.headers.cookie ?? '').split(';')) {
    const [name, ...value] = part.trim().split('=');
    if (name === COOKIE) return { token: value.join('='), person: sessions.get(value.join('=')) ?? null };
  }
  return { token: null, person: null };
}

async function jsonBody(req) {
  let text = '';
  for await (const chunk of req) {
    text += chunk;
    if (text.length > 4096) throw new Error('too large');
  }
  return text ? JSON.parse(text) : {};
}

/** The app's own routes: its pretend sign-in, and tickets for whoever it signed in. */
async function appRoute(req, res, path) {
  const { token, person } = sessionOf(req);
  if (req.method === 'GET' && path === '/app/me') return send(res, 200, { person, people: PEOPLE });
  if (req.method !== 'POST') return send(res, 405, { code: 'method_not_allowed' });
  // A JSON body needs a preflight from another origin, so a plain cross-site form cannot post here.
  if (!/^application\/json\b/.test(req.headers['content-type'] ?? '')) return send(res, 415, { code: 'json_required' });
  let body;
  try { body = await jsonBody(req); } catch { return send(res, 400, { code: 'invalid_json' }); }

  if (path === '/app/login') {
    // A real app checks a password, or signs in with Google, here. This demo trusts the choice.
    const who = PEOPLE.find(p => p.id === body?.person);
    if (!who) return send(res, 400, { code: 'unknown_person' });
    if (token) sessions.delete(token);
    const fresh = randomBytes(32).toString('base64url');
    sessions.set(fresh, who);
    return send(res, 200, { person: who }, { 'set-cookie': `${COOKIE}=${fresh}; Path=/; HttpOnly; SameSite=Lax` });
  }
  if (path === '/app/logout') {
    if (token) sessions.delete(token);
    return send(res, 200, { person: null }, { 'set-cookie': `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` });
  }
  if (path === '/app/ticket') {
    if (!person) return send(res, 401, { code: 'signed_out' });
    // The id comes from this app's session, never from the request.
    const { data, error } = await haystash.auth.createTicket({ id: person.id, name: person.name });
    if (error) {
      console.error(`own-signin: no ticket for ${person.id}: ${error.code}`);
      return send(res, 502, { code: error.code });
    }
    return send(res, 200, { userId: person.id, ticket: data.ticket });
  }
  return send(res, 404, { code: 'not_found' });
}

/** Pass the request to the Haystash DB server and stream the answer back, unchanged. */
function forward(req, res, target) {
  const named = new Set((req.headers.connection ?? '').toLowerCase().split(',').map(s => s.trim()));
  const headers = {};
  for (const [k, v] of Object.entries(req.headers)) if (!DROP_UP.has(k) && !named.has(k)) headers[k] = v;
  const open = upstream.protocol === 'https:' ? httpsRequest : httpRequest;
  const up = open(new URL(target, upstream), { method: req.method, headers }, upRes => {
    const namedDown = new Set((upRes.headers.connection ?? '').toLowerCase().split(',').map(s => s.trim()));
    const down = {};
    for (const [k, v] of Object.entries(upRes.headers)) if (!DROP_DOWN.has(k) && !namedDown.has(k)) down[k] = v;
    res.writeHead(upRes.statusCode, down);
    upRes.pipe(res);
  });
  up.on('error', () => {
    if (!res.headersSent) send(res, 502, { code: 'haystash_unreachable', message: `the Haystash DB server at ${upstream.origin} did not answer` });
    else res.destroy();
  });
  res.on('close', () => { if (!res.writableFinished) up.destroy(); });
  req.pipe(up);
}

const server = createServer(async (req, res) => {
  try {
    // Parsed, so "/v1/../admin" and the like are resolved before the path is checked.
    const url = new URL(req.url, 'http://app.invalid');
    const path = url.pathname;
    if (FORWARDED.some(p => path.startsWith(p))) return forward(req, res, path + url.search);
    if (path.startsWith('/app/')) return await appRoute(req, res, path);
    const file = STATIC[path];
    if (file && (req.method === 'GET' || req.method === 'HEAD')) {
      const bytes = await readFile(file[0]);
      res.writeHead(200, { 'content-type': file[1], 'cache-control': 'no-cache', 'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer', ...(file[1].startsWith('text/html') ? { 'content-security-policy': CSP } : {}) });
      return res.end(req.method === 'HEAD' ? undefined : bytes);
    }
    send(res, 404, 'Not found. This demo serves its page, /app/, and forwards only /v1/, /gate/ and /sdk/.');
  } catch (e) {
    console.error(`own-signin: ${req.method} ${req.url?.split('?')[0]} failed: ${e?.code ?? e?.name ?? 'error'}`);
    if (!res.headersSent) send(res, 500, { code: 'internal' });
    else res.destroy();
  }
});

server.listen(port, '127.0.0.1', () => {
  const { port: actual } = server.address();
  console.log(`own-signin: listening on http://127.0.0.1:${actual}/ (Haystash DB at ${upstream.origin})`);
});
