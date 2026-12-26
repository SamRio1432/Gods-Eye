// Integration tests: verify every API handler applies the security guard
// (CORS preflight + rate limit + security headers).
//
// Runs with plain Node (--input-type=module), no framework.
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';

const API_DIR = new URL('.', import.meta.url).pathname;

// All handler files (exclude _* helpers and the test itself)
const handlerFiles = fs.readdirSync(API_DIR)
  .filter(f => f.endsWith('.js') && !f.startsWith('_') && f !== '_security.test.js')
  .sort();

let checked = 0;
let failed = 0;

for (const f of handlerFiles) {
  const src = fs.readFileSync(path.join(API_DIR, f), 'utf8');

  // 1. Must import guard + handleCorsPreflight from _security.js
  assert.ok(
    src.includes("from './_security.js'") || src.includes(`from "./_security.js"`),
    `${f}: must import from _security.js`
  );
  assert.ok(
    src.includes('guard') && src.includes('handleCorsPreflight'),
    `${f}: must import guard and handleCorsPreflight`
  );

  // 2. Handler must call handleCorsPreflight before guard
  assert.ok(
    src.includes('if (handleCorsPreflight(req, res)) return;'),
    `${f}: must call handleCorsPreflight before guard`
  );
  assert.ok(
    src.includes('if (!guard(req, res)) return;'),
    `${f}: must call guard`
  );

  // 3. Must not leak internal error details in responses
  assert.ok(!src.includes('detail: String('), `${f}: must not leak detail: String(...)`);
  assert.ok(!src.includes('detail: e.message'), `${f}: must not leak detail: e.message`);
  assert.ok(!src.includes('message: String('), `${f}: must not leak message: String(...)`);
  assert.ok(!src.includes('detail: msg'), `${f}: must not leak detail: msg`);

  // 4. Must not use console.warn with e.message in response (only in logging is OK)
  // (console.warn is fine — server-side only)

  checked++;
  console.log(`ok: ${f}`);
}

console.log(`\nAll ${checked} handler files passed security integration tests.`);

// ---- Behavioural test: mock req/res through guard ----
function mkReq({ ip = '10.0.0.1', url = '/api/ship-history', origin = 'https://gods-eye-phi.vercel.app', method = 'GET', headers = {} } = {}) {
  const h = { ...headers };
  if (ip) h['x-forwarded-for'] = ip;
  if (origin) h.origin = origin;
  return { method, url, headers: h, socket: { remoteAddress: '0.0.0.0' } };
}
function mkRes() {
  const headers = {};
  let statusCode = 200;
  let body = null;
  let ended = false;
  return {
    setHeader(k, v) { headers[k] = v; },
    status(code) { statusCode = code; return this; },
    json(b) { body = b; return this; },
    end() { ended = true; return this; },
    get headers() { return headers; },
    get statusCode() { return statusCode; },
    get body() { return body; },
    get ended() { return ended; },
  };
}

import { guard, handleCorsPreflight, rateLimit } from './_security.js';

// Preflight OPTIONS returns 204 with CORS headers
{
  const req = mkReq({ method: 'OPTIONS', origin: 'https://gods-eye-phi.vercel.app', url: '/api/ship-history' });
  const res = mkRes();
  assert.strictEqual(handleCorsPreflight(req, res), true, 'preflight returns true');
  assert.strictEqual(res.statusCode, 204, 'preflight status 204');
  assert.strictEqual(res.headers['Access-Control-Allow-Origin'], 'https://gods-eye-phi.vercel.app');
  assert.ok(res.headers['Access-Control-Allow-Methods'].includes('GET'), 'preflight allows GET');
  console.log('ok: CORS preflight returns 204 with headers');
}

// Non-OPTIONS request passes through preflight
{
  const req = mkReq({ method: 'GET' });
  const res = mkRes();
  assert.strictEqual(handleCorsPreflight(req, res), false, 'non-OPTIONS returns false');
  assert.strictEqual(res.statusCode, 200, 'non-OPTIONS status unchanged');
  console.log('ok: non-OPTIONS passes through preflight');
}

// Disallowed origin gets 403
{
  const req = mkReq({ origin: 'https://evil.example.com' });
  const res = mkRes();
  assert.strictEqual(guard(req, res), false, 'disallowed origin returns false');
  assert.strictEqual(res.statusCode, 403, 'disallowed origin status 403');
  assert.strictEqual(res.body.error, 'origin not allowed');
  console.log('ok: guard rejects disallowed origin');
}

// Allowed origin gets security headers + rate limit headers
{
  const req = mkReq({ origin: 'https://gods-eye-phi.vercel.app' });
  const res = mkRes();
  assert.strictEqual(guard(req, res), true, 'allowed origin passes');
  assert.strictEqual(res.headers['X-Content-Type-Options'], 'nosniff');
  assert.strictEqual(res.headers['X-Frame-Options'], 'DENY');
  assert.strictEqual(res.headers['Referrer-Policy'], 'no-referrer');
  assert.strictEqual(res.headers['X-RateLimit-Limit'], '30');
  assert.ok(parseInt(res.headers['X-RateLimit-Remaining']) <= 30);
  console.log('ok: guard sets security + rate-limit headers');
}

// Rate limit blocks after DEFAULT_LIMIT requests
{
  const req = mkReq({ ip: '10.0.0.5', url: '/api/military-bases' });
  const res = mkRes();
  let allowed = 0;
  for (let i = 0; i < 30; i++) {
    const r2 = mkReq({ ip: '10.0.0.5', url: '/api/military-bases' });
    const res2 = mkRes();
    if (guard(r2, res2)) allowed++;
  }
  assert.strictEqual(allowed, 30, 'exactly 30 allowed');
  const res2 = mkRes();
  assert.strictEqual(guard(req, res2), false, '31st blocked');
  assert.strictEqual(res2.statusCode, 429, 'rate limit status 429');
  assert.strictEqual(res2.body.error, 'too many requests');
  console.log('ok: rate limit blocks after 30 requests');
}

// Query-parameter bypass: different query params share same limit bucket
{
  const ip = '10.0.0.6';
  let allowed = 0;
  for (let i = 0; i < 30; i++) {
    const r = mkReq({ ip, url: `/api/ship-history?mmsi=${i}` });
    const res = mkRes();
    if (guard(r, res)) allowed++;
  }
  assert.strictEqual(allowed, 30, 'query params share limit bucket');
  const res = mkRes();
  assert.strictEqual(guard(mkReq({ ip, url: '/api/ship-history?mmsi=999' }), res), false, 'different query still blocked');
  console.log('ok: query-parameter bypass prevented');
}

console.log('\nAll behavioural tests passed.');
