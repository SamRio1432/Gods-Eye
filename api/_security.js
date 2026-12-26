// Shared security helpers for God's Eye API endpoints.
//
// Each api/*.js handler is a standalone Vercel serverless function with no
// shared middleware, so these helpers are imported and called explicitly at
// the top of every handler that should be protected.
//
// Rate limiting is per warm instance (module-level Map). Vercel may run many
// instances, so this is a per-instance soft cap — defense in depth, not a
// hard global guarantee. Pair with Vercel platform-level rate limiting for
// production hardening (vercel.json rate limits or a WAF in front).

// In-memory rate-limit state: key -> { count, resetAt }
// Key format: `${ip}:${pathname}` — query parameters are deliberately
// stripped so that ?mmsi=1 and ?mmsi=2 share the same bucket per endpoint.
const LIMITS = new Map();

// Defaults: 30 requests per 60-second window per IP per endpoint.
// Override by passing your own limit/windowMs to rateLimit().
const DEFAULT_LIMIT = 30;
const DEFAULT_WINDOW_MS = 60 * 1000;

// Allowed origins for CORS. Production domain first; localhost for local
// development. Anything else gets a 403.
const ALLOWED_ORIGINS = new Set([
  'https://gods-eye-phi.vercel.app',
  'http://localhost:3000',
  'http://127.0.0.1:3000',
]);

// Real client IP, accounting for Vercel's proxy chain.
// Per Vercel's request-headers documentation, Vercel OVERWRITES
// x-forwarded-for with the public IP of the client and does not forward
// external IPs (to prevent IP spoofing). The header therefore contains a
// single IP set by Vercel's edge — not a comma-separated list. Taking the
// last entry is correct (it returns the only entry) and is defensive
// against any future proxy chain that might append additional IPs.
// Source: https://vercel.com/docs/headers/request-headers#x-forwarded-for
function clientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (fwd) {
    const parts = String(fwd).split(',').map(p => p.trim()).filter(Boolean);
    return parts[parts.length - 1];
  }
  const real = req.headers['x-real-ip'];
  if (real) return String(real).trim();
  return req.socket?.remoteAddress || 'unknown';
}

// Extract the pathname without query string, so rate limits are scoped by
// endpoint not by individual query parameters (which would allow bypass
// via ?mmsi=1 vs ?mmsi=2).
function pathname(req) {
  const u = req.url || '';
  const q = u.indexOf('?');
  return q >= 0 ? u.slice(0, q) : u;
}

// Returns { allowed, remaining, resetAt }. Caller should reject with 429
// when !allowed.
export function rateLimit(req, { limit = DEFAULT_LIMIT, windowMs = DEFAULT_WINDOW_MS } = {}) {
  const ip = clientIp(req);
  const key = `${ip}:${pathname(req)}`;
  const now = Date.now();
  const hit = LIMITS.get(key);

  if (!hit || now >= hit.resetAt) {
    LIMITS.set(key, { count: 1, resetAt: now + windowMs });
    return { allowed: true, remaining: limit - 1, resetAt: now + windowMs };
  }

  hit.count++;
  if (hit.count > limit) {
    return { allowed: false, remaining: 0, resetAt: hit.resetAt };
  }
  return { allowed: true, remaining: limit - hit.count, resetAt: hit.resetAt };
}

// Set security headers on every API response.
export function setSecurityHeaders(res) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  // Content-Security-Policy: APIs return JSON, never HTML.
  res.setHeader('Content-Security-Policy', "default-src 'none'; frame-ancestors 'none';");
}

// Handle CORS preflight (OPTIONS) requests. Returns true when a preflight
// response was fully written (caller should return early). Returns false for
// non-OPTIONS requests so normal processing continues.
//
// OPTIONS responses carry the same security headers as real responses, and
// disallowed origins are rejected with 403 (consistent with setCorsHeaders).
export function handleCorsPreflight(req, res) {
  if (req.method !== 'OPTIONS') return false;
  setSecurityHeaders(res);
  const origin = req.headers.origin;
  if (!origin) {
    // No Origin header: non-browser preflight, allow with empty CORS.
    res.setHeader('Content-Length', '0');
    res.status(204).end();
    return true;
  }
  if (!ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Content-Type', 'application/json');
    res.status(403).json({ error: 'origin not allowed' });
    return true;
  }
  res.setHeader('Access-Control-Allow-Origin', origin);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
  res.setHeader('Access-Control-Max-Age', '86400');
  res.setHeader('Vary', 'Origin');
  res.setHeader('Content-Length', '0');
  res.status(204).end();
  return true;
}

// Set CORS headers on actual requests. Returns false (and sets a 403) when
// the origin is not allowed; caller should return early. Returns true when
// CORS is set (or no Origin header was sent — e.g. curl / server-to-server).
//
// NOTE: Requests without an Origin header are allowed because this API is
// same-origin with the website (api/ on gods-eye-phi.vercel.app); same-origin
// browser fetches do not always send an Origin header, and rejecting them
// would break the app. This is a known gap — full protection requires
// proper authentication, which is out of scope for this change. Rate
// limiting still applies to no-Origin requests.
export function setCorsHeaders(req, res) {
  const origin = req.headers.origin;
  if (!origin) return true; // no origin header: non-browser client, allow
  if (ALLOWED_ORIGINS.has(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
    res.setHeader('Vary', 'Origin');
    return true;
  }
  res.setHeader('Content-Type', 'application/json');
  res.status(403).json({ error: 'origin not allowed' });
  return false;
}

// Sanitized JSON error response — never leaks stack traces or internals.
export function jsonError(res, status, message) {
  res.setHeader('Content-Type', 'application/json');
  res.status(status).json({ error: message });
}

// Replace an Error with a safe, user-facing message. Internal details are
// logged server-side (by the caller) but never returned to the client.
export function sanitizeError(e) {
  return { error: 'internal error' };
}

// Wrapper: run CORS preflight check + rate limit + CORS + security headers
// before the handler. Returns false if the request was rejected (caller
// should return early).
export function guard(req, res, { rateLimited = true } = {}) {
  // CORS preflight is handled by handleCorsPreflight before guard is called.
  setSecurityHeaders(res);
  if (!setCorsHeaders(req, res)) return false;
  if (rateLimited) {
    const rl = rateLimit(req);
    res.setHeader('X-RateLimit-Limit', String(DEFAULT_LIMIT));
    res.setHeader('X-RateLimit-Remaining', String(rl.remaining));
    res.setHeader('X-RateLimit-Reset', String(Math.ceil(rl.resetAt / 1000)));
    if (!rl.allowed) {
      res.setHeader('Retry-After', String(Math.ceil((rl.resetAt - Date.now()) / 1000) || 1));
      jsonError(res, 429, 'too many requests');
      return false;
    }
  }
  return true;
}

export { DEFAULT_LIMIT, DEFAULT_WINDOW_MS, clientIp, pathname };
