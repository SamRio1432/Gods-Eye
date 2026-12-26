// Genuine handler-level tests: import and invoke actual API handlers.
// These execute the handler code with mock req/res objects and assert on
// real response output. NOT source-text checks.
//
// Runs with plain Node (package.json has "type": "module").
import assert from 'node:assert';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const API_DIR = path.join(new URL('.', import.meta.url).pathname);

// Helper: import a handler by filename from the api/ directory.
async function loadHandler(name) {
  const filePath = pathToFileURL(path.join(API_DIR, `${name}.js`)).href;
  return (await import(filePath)).default;
}

// ---- mock req/res ----
function mkReq({
  method = 'GET',
  url = '/api/ship-history',
  origin = 'https://gods-eye-phi.vercel.app',
  ip = '10.0.0.1',
  headers = {},
} = {}) {
  const h = { ...headers };
  if (ip) h['x-forwarded-for'] = ip;
  if (origin) h.origin = origin;
  // Parse query string like Vercel does
  const query = {};
  const qIdx = url.indexOf('?');
  if (qIdx >= 0) {
    for (const pair of url.slice(qIdx + 1).split('&')) {
      const [k, v] = pair.split('=');
      if (k) query[decodeURIComponent(k)] = v ? decodeURIComponent(v) : '';
    }
  }
  return { method, url, headers: h, socket: { remoteAddress: '0.0.0.0' }, query };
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

let passed = 0;
let failed = 0;

// Assert then await an async handler, then assert again.
async function check(name, before, handler, req, res, after) {
  try {
    if (before) before(res);
    await handler(req, res);
    if (after) after(res);
    passed++;
    console.log(`ok: ${name}`);
  } catch (e) {
    failed++;
    console.error(`FAIL: ${name} — ${e.message}`);
  }
}

// ---- Load all static-data handlers ----
const staticHandlers = [
  'military-bases',
  'fabs',
  'lng-terminals',
  'gas-processing',
  'pipelines',
  'ports-major',
  'airlines',
];

async function testStaticHandlers() {
  for (const name of staticHandlers) {
    const handler = await loadHandler(name);

    // GET request with allowed origin
    await check(`${name}: GET allowed origin 200`, null, handler,
      mkReq({ url: `/api/${name}`, origin: 'https://gods-eye-phi.vercel.app' }),
      mkRes(),
      (res) => {
        assert.strictEqual(res.statusCode, 200, `${name}: status`);
        assert.strictEqual(res.headers['X-Content-Type-Options'], 'nosniff', `${name}: nosniff`);
        assert.strictEqual(res.headers['X-Frame-Options'], 'DENY', `${name}: DENY`);
        assert.strictEqual(res.headers['Referrer-Policy'], 'no-referrer', `${name}: referrer`);
        assert.strictEqual(res.headers['Access-Control-Allow-Origin'], 'https://gods-eye-phi.vercel.app', `${name}: CORS`);
        assert.ok(res.body && typeof res.body === 'object', `${name}: JSON body`);
        assert.ok(res.body.count !== undefined || res.body.features !== undefined, `${name}: count/features`);
      }
    );

    // Disallowed origin → 403
    await check(`${name}: disallowed origin 403`, null, handler,
      mkReq({ url: `/api/${name}`, origin: 'https://evil.example.com' }),
      mkRes(),
      (res) => {
        assert.strictEqual(res.statusCode, 403, `${name}: 403`);
        assert.strictEqual(res.body.error, 'origin not allowed', `${name}: message`);
      }
    );

    // OPTIONS preflight → 204 with security + CORS headers
    await check(`${name}: OPTIONS preflight 204`, null, handler,
      mkReq({ method: 'OPTIONS', url: `/api/${name}`, origin: 'https://gods-eye-phi.vercel.app' }),
      mkRes(),
      (res) => {
        assert.strictEqual(res.statusCode, 204, `${name}: preflight status`);
        assert.strictEqual(res.headers['X-Content-Type-Options'], 'nosniff', `${name}: preflight nosniff`);
        assert.strictEqual(res.headers['X-Frame-Options'], 'DENY', `${name}: preflight DENY`);
        assert.strictEqual(res.headers['Access-Control-Allow-Origin'], 'https://gods-eye-phi.vercel.app', `${name}: preflight CORS`);
        assert.ok(res.headers['Access-Control-Allow-Methods'].includes('OPTIONS'), `${name}: preflight allows OPTIONS`);
      }
    );

    // No Origin header → allowed (non-browser client)
    await check(`${name}: no-origin allowed`, null, handler,
      mkReq({ url: `/api/${name}`, origin: null }),
      mkRes(),
      (res) => {
        assert.strictEqual(res.statusCode, 200, `${name}: no-origin status`);
      }
    );

    // OPTIONS with disallowed origin → 403 with security headers
    await check(`${name}: OPTIONS disallowed origin 403`, null, handler,
      mkReq({ method: 'OPTIONS', url: `/api/${name}`, origin: 'https://evil.example.com' }),
      mkRes(),
      (res) => {
        assert.strictEqual(res.statusCode, 403, `${name}: preflight disallowed 403`);
        assert.strictEqual(res.body.error, 'origin not allowed', `${name}: preflight disallowed message`);
        assert.strictEqual(res.headers['X-Content-Type-Options'], 'nosniff', `${name}: preflight disallowed nosniff`);
        assert.strictEqual(res.headers['X-Frame-Options'], 'DENY', `${name}: preflight disallowed DENY`);
      }
    );

    // OPTIONS with no Origin header → 204 with security headers (no CORS)
    await check(`${name}: OPTIONS no-origin 204`, null, handler,
      mkReq({ method: 'OPTIONS', url: `/api/${name}`, origin: null }),
      mkRes(),
      (res) => {
        assert.strictEqual(res.statusCode, 204, `${name}: preflight no-origin status`);
        assert.strictEqual(res.headers['X-Content-Type-Options'], 'nosniff', `${name}: preflight no-origin nosniff`);
        assert.strictEqual(res.headers['X-Frame-Options'], 'DENY', `${name}: preflight no-origin DENY`);
      }
    );
  }
}

// ---- Test ship-history with missing DB (503, no error leak) ----
async function testShipHistoryMissingDB() {
  const handler = await loadHandler('ship-history');
  const req = mkReq({ url: '/api/ship-history?mmsi=1234567', origin: 'https://gods-eye-phi.vercel.app' });
  const res = mkRes();
  await handler(req, res);
  assert.strictEqual(res.statusCode, 503, 'ship-history: 503 when DB unavailable');
  assert.ok(!res.body.detail, 'ship-history: no detail field leaked');
  assert.ok(!String(res.body.error).includes('DATABASE_URL'), 'ship-history: no env var in error');
}

// ---- Test rate limiting against a real handler ----
async function testRateLimitOnHandler() {
  const handler = await loadHandler('fabs');
  const ip = '10.0.0.99';
  let allowed = 0;
  for (let i = 0; i < 30; i++) {
    const res = mkRes();
    await handler(mkReq({ ip, url: '/api/fabs', origin: 'https://gods-eye-phi.vercel.app' }), res);
    if (res.statusCode === 200) allowed++;
  }
  assert.strictEqual(allowed, 30, 'rate limit: exactly 30 allowed');

  const res = mkRes();
  await handler(mkReq({ ip, url: '/api/fabs', origin: 'https://gods-eye-phi.vercel.app' }), res);
  assert.strictEqual(res.statusCode, 429, 'rate limit: 31st is 429');
  assert.strictEqual(res.body.error, 'too many requests', 'rate limit: error message');
  assert.ok(res.headers['Retry-After'], 'rate limit: Retry-After header set');
}

// ---- Test query-parameter bypass against a real handler ----
async function testQueryParamBypass() {
  const handler = await loadHandler('pipelines');
  const ip = '10.0.0.88';
  for (let i = 0; i < 30; i++) {
    const res = mkRes();
    await handler(mkReq({ ip, url: `/api/pipelines?id=${i}`, origin: 'https://gods-eye-phi.vercel.app' }), res);
    assert.strictEqual(res.statusCode, 200, `pipelines: request ${i} allowed`);
  }
  // 31st with a different query param must STILL be blocked (pathname-based key)
  const res = mkRes();
  await handler(mkReq({ ip, url: '/api/pipelines?id=999', origin: 'https://gods-eye-phi.vercel.app' }), res);
  assert.strictEqual(res.statusCode, 429, 'pipelines: different query param still blocked');
}

await testStaticHandlers();
await testShipHistoryMissingDB();
await testRateLimitOnHandler();
await testQueryParamBypass();

console.log(`\nHandler-level tests: ${passed} passed, ${failed} failed`);
if (failed > 0) process.exit(1);
