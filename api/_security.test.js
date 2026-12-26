// Tests for api/_security.js — runs with plain Node, no framework.
import assert from 'node:assert';
import {
  rateLimit,
  setCorsHeaders,
  setSecurityHeaders,
  jsonError,
  clientIp,
  DEFAULT_LIMIT,
  DEFAULT_WINDOW_MS,
} from './_security.js';

// ---- mock req/res helpers ----
function req({ ip = '1.2.3.4', url = '/api/test', origin = 'https://gods-eye-phi.vercel.app', headers = {} } = {}) {
  const h = { ...headers };
  if (ip) h['x-forwarded-for'] = ip;
  if (origin) h.origin = origin;
  return {
    url,
    headers: h,
    socket: { remoteAddress: '0.0.0.0' },
  };
}
function mkRes() {
  const headers = {};
  let statusCode = 200;
  let body = null;
  return {
    setHeader(k, v) { headers[k] = v; },
    status(code) { statusCode = code; return this; },
    json(b) { body = b; return this; },
    get headers() { return headers; },
    get statusCode() { return statusCode; },
    get body() { return body; },
  };
}

// ---- rateLimit ----
{
  const r = req({ ip: '1.2.3.4', url: '/api/ship-history' });
  let allowed = 0;
  for (let i = 0; i < DEFAULT_LIMIT; i++) {
    if (rateLimit(r).allowed) allowed++;
  }
  assert.strictEqual(allowed, DEFAULT_LIMIT, 'should allow exactly DEFAULT_LIMIT requests');
  assert.strictEqual(rateLimit(r).allowed, false, 'should block request DEFAULT_LIMIT+1');
  console.log('ok: rate limit blocks after DEFAULT_LIMIT requests');

  // different IP = separate limit
  const r2 = req({ ip: '5.6.7.8', url: '/api/ship-history' });
  assert.strictEqual(rateLimit(r2).allowed, true, 'different IP should be allowed');
  console.log('ok: rate limit is per-IP');

  // different endpoint = separate limit
  const r3 = req({ ip: '1.2.3.4', url: '/api/military-bases' });
  assert.strictEqual(rateLimit(r3).allowed, true, 'different endpoint should be allowed');
  console.log('ok: rate limit is per-endpoint');

  // remaining count decrements
  const r4 = req({ ip: '9.9.9.9', url: '/api/test' });
  const first = rateLimit(r4);
  assert.strictEqual(first.remaining, DEFAULT_LIMIT - 1);
  const second = rateLimit(r4);
  assert.strictEqual(second.remaining, DEFAULT_LIMIT - 2);
  console.log('ok: rate limit remaining counts down');
}

// ---- CORS ----
{
  // allowed origin
  const r = req({ origin: 'https://gods-eye-phi.vercel.app' });
  const res = mkRes();
  assert.strictEqual(setCorsHeaders(r, res), true, 'allowed origin returns true');
  assert.strictEqual(res.headers['Access-Control-Allow-Origin'], 'https://gods-eye-phi.vercel.app');
  console.log('ok: CORS allows production origin');

  // localhost allowed
  const r2 = req({ origin: 'http://localhost:3000' });
  const res2 = mkRes();
  assert.strictEqual(setCorsHeaders(r2, res2), true, 'localhost returns true');
  assert.strictEqual(res2.headers['Access-Control-Allow-Origin'], 'http://localhost:3000');
  console.log('ok: CORS allows localhost');

  // disallowed origin -> 403
  const r3 = req({ origin: 'https://evil.example.com' });
  const res3 = mkRes();
  assert.strictEqual(setCorsHeaders(r3, res3), false, 'disallowed origin returns false');
  assert.strictEqual(res3.statusCode, 403);
  assert.strictEqual(res3.body.error, 'origin not allowed');
  console.log('ok: CORS rejects disallowed origin with 403');

  // no origin header -> allowed (non-browser client)
  const r4 = req({ origin: null });
  const res4 = mkRes();
  assert.strictEqual(setCorsHeaders(r4, res4), true, 'no origin returns true');
  assert.strictEqual(res4.statusCode, 200);
  console.log('ok: CORS allows requests without Origin header');
}

// ---- security headers ----
{
  const res = mkRes();
  setSecurityHeaders(res);
  assert.strictEqual(res.headers['X-Content-Type-Options'], 'nosniff');
  assert.strictEqual(res.headers['X-Frame-Options'], 'DENY');
  assert.strictEqual(res.headers['Referrer-Policy'], 'no-referrer');
  assert.ok(res.headers['Content-Security-Policy'].includes("frame-ancestors 'none'"));
  console.log('ok: security headers set');
}

// ---- jsonError ----
{
  const res = mkRes();
  jsonError(res, 429, 'too many requests');
  assert.strictEqual(res.statusCode, 429);
  assert.strictEqual(res.headers['Content-Type'], 'application/json');
  assert.strictEqual(res.body.error, 'too many requests');
  console.log('ok: jsonError returns sanitized error');
}

// ---- clientIp ----
{
  // x-forwarded-for: Vercel APPENDS the real client IP, so the LAST value
  // is trustworthy. The first value may be client-spoofed.
  const r = req({ ip: null, headers: { 'x-forwarded-for': '203.0.113.5, 10.0.0.1' } });
  assert.strictEqual(clientIp(r), '10.0.0.1', 'last x-forwarded-for IP is trustworthy');
  console.log('ok: clientIp uses last (trustworthy) x-forwarded-for IP');

  // Single IP: first == last == only
  const r1 = req({ ip: null, headers: { 'x-forwarded-for': '203.0.113.5' } });
  assert.strictEqual(clientIp(r1), '203.0.113.5');
  console.log('ok: clientIp handles single x-forwarded-for IP');

  // x-real-ip fallback (no x-forwarded-for)
  const r2 = req({ ip: null, headers: { 'x-real-ip': '198.51.100.7' } });
  assert.strictEqual(clientIp(r2), '198.51.100.7');
  console.log('ok: clientIp falls back to x-real-ip');

  // socket.remoteAddress fallback
  const r3 = req({ ip: null, headers: {} });
  r3.socket.remoteAddress = '192.0.2.1';
  assert.strictEqual(clientIp(r3), '192.0.2.1');
  console.log('ok: clientIp falls back to socket.remoteAddress');
}

// ---- defaults ----
{
  assert.strictEqual(DEFAULT_LIMIT, 30);
  assert.strictEqual(DEFAULT_WINDOW_MS, 60 * 1000);
  console.log('ok: default limits are 30 req / 60s');
}

console.log('\nAll security tests passed.');
