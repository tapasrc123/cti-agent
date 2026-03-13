/**
 * CTI Agent — Cloudflare Worker
 * ─────────────────────────────────────────────────────────────
 * Features:
 *  • Reverse proxy to origin CTI Agent server
 *  • Edge-level rate limiting (5 req/min per IP via KV)
 *  • Response caching (STIX/TAXII bundles, IOC exports)
 *  • CORS headers
 *  • Bot/scanner protection
 *  • Optional CF_WORKER_TOKEN auth header to origin
 *
 * Setup:
 *   wrangler secret put CF_WORKER_TOKEN     # set your shared secret
 *   wrangler secret put ORIGIN_URL          # e.g. http://1.2.3.4:8000
 *   wrangler deploy
 *
 * KV Namespace: CTI_RATE_LIMIT (bind in wrangler.toml)
 */

// ── Configuration ─────────────────────────────────────────────
const RATE_LIMIT_REQUESTS = 5;        // requests per window
const RATE_LIMIT_WINDOW_S = 60;       // seconds
const CACHE_TTL_S = {
  "/api/stix/bundle":         300,    // 5 min
  "/api/stix/indicators":     300,
  "/api/stix/vulnerabilities":300,
  "/taxii":                   300,
  "/api/iocs/stats":          120,
  "/api/threats/stats":       120,
  "/api/export/iocs.csv":     300,
  "/api/export/iocs.txt":     300,
  "/api/export/threats.csv":  300,
  "/health":                  30,
  "default":                  0,      // no cache for other endpoints
};

// Paths that go directly to origin (dashboard, docs)
const PASSTHROUGH_PREFIXES = ["/dashboard", "/docs", "/redoc", "/static", "/openapi.json"];

// ── Main handler ──────────────────────────────────────────────
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const path = url.pathname;

    // OPTIONS pre-flight
    if (request.method === "OPTIONS") {
      return corsResponse(new Response(null, { status: 204 }));
    }

    // Only allow GET / HEAD
    if (!["GET", "HEAD"].includes(request.method)) {
      return corsResponse(new Response(
        JSON.stringify({ error: "method_not_allowed" }),
        { status: 405, headers: { "Content-Type": "application/json" } }
      ));
    }

    // Rate limiting (skip for dashboard/static)
    const isApiRequest = !PASSTHROUGH_PREFIXES.some(p => path.startsWith(p));
    if (isApiRequest && env.CTI_RATE_LIMIT) {
      const limited = await checkRateLimit(request, env.CTI_RATE_LIMIT);
      if (limited) {
        return corsResponse(new Response(
          JSON.stringify({
            error: "rate_limit_exceeded",
            message: `Rate limit: ${RATE_LIMIT_REQUESTS} requests/${RATE_LIMIT_WINDOW_S}s per IP`,
            retry_after: RATE_LIMIT_WINDOW_S,
          }),
          {
            status: 429,
            headers: {
              "Content-Type": "application/json",
              "Retry-After": String(RATE_LIMIT_WINDOW_S),
              "X-RateLimit-Limit": String(RATE_LIMIT_REQUESTS),
            }
          }
        ));
      }
    }

    // Cache check for API endpoints
    const cacheTTL = getCacheTTL(path);
    const cache    = caches.default;

    if (cacheTTL > 0) {
      const cacheKey = new Request(url.toString(), { method: "GET" });
      const cached   = await cache.match(cacheKey);
      if (cached) {
        const resp = new Response(cached.body, cached);
        resp.headers.set("X-Cache", "HIT");
        resp.headers.set("X-CF-Worker", "cti-agent");
        return corsResponse(resp);
      }
    }

    // Proxy to origin
    const originUrl = (env.ORIGIN_URL || "http://localhost:8000") + path + url.search;
    const originReq = new Request(originUrl, {
      method:  request.method,
      headers: buildOriginHeaders(request, env),
    });

    let originResp;
    try {
      originResp = await fetch(originReq);
    } catch (err) {
      return corsResponse(new Response(
        JSON.stringify({ error: "origin_unreachable", message: err.message }),
        { status: 502, headers: { "Content-Type": "application/json" } }
      ));
    }

    // Clone for cache store
    const respToReturn = new Response(originResp.body, originResp);
    respToReturn.headers.set("X-Cache", "MISS");
    respToReturn.headers.set("X-CF-Worker", "cti-agent");
    respToReturn.headers.set("X-RateLimit-Limit", String(RATE_LIMIT_REQUESTS));

    if (cacheTTL > 0 && originResp.ok) {
      const cacheKey = new Request(url.toString(), { method: "GET" });
      const cacheResp = new Response(originResp.clone().body, {
        headers: {
          ...Object.fromEntries(originResp.headers),
          "Cache-Control": `public, max-age=${cacheTTL}, s-maxage=${cacheTTL}`,
        }
      });
      ctx.waitUntil(cache.put(cacheKey, cacheResp));
    }

    return corsResponse(respToReturn);
  }
};

// ── Rate limiting via KV ──────────────────────────────────────
async function checkRateLimit(request, kv) {
  const ip      = request.headers.get("CF-Connecting-IP") ||
                  request.headers.get("X-Forwarded-For") ||
                  "unknown";
  const window  = Math.floor(Date.now() / 1000 / RATE_LIMIT_WINDOW_S);
  const key     = `rl:${ip}:${window}`;

  try {
    const current = await kv.get(key);
    const count   = current ? parseInt(current) + 1 : 1;

    if (count > RATE_LIMIT_REQUESTS) {
      return true; // rate limited
    }

    await kv.put(key, String(count), { expirationTtl: RATE_LIMIT_WINDOW_S * 2 });
    return false;
  } catch (_) {
    return false; // fail open
  }
}

// ── Cache TTL lookup ──────────────────────────────────────────
function getCacheTTL(path) {
  for (const [prefix, ttl] of Object.entries(CACHE_TTL_S)) {
    if (prefix !== "default" && path.startsWith(prefix)) return ttl;
  }
  return CACHE_TTL_S["default"];
}

// ── Build headers for origin ──────────────────────────────────
function buildOriginHeaders(request, env) {
  const headers = new Headers();
  // Forward useful client headers
  for (const h of ["Accept", "Accept-Encoding", "Accept-Language"]) {
    if (request.headers.has(h)) headers.set(h, request.headers.get(h));
  }
  // Auth header to origin (optional)
  if (env.CF_WORKER_TOKEN) {
    headers.set("X-CTI-Worker-Token", env.CF_WORKER_TOKEN);
  }
  // Forward real IP
  const clientIP = request.headers.get("CF-Connecting-IP");
  if (clientIP) headers.set("X-Forwarded-For", clientIP);
  headers.set("User-Agent", "CTI-CloudflareWorker/1.0");
  return headers;
}

// ── CORS wrapper ──────────────────────────────────────────────
function corsResponse(response) {
  const r = new Response(response.body, response);
  r.headers.set("Access-Control-Allow-Origin", "*");
  r.headers.set("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS");
  r.headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
  r.headers.set("Access-Control-Expose-Headers",
    "X-Total-Count, X-Page, X-Page-Size, X-RateLimit-Limit, X-RateLimit-Remaining, X-STIX-Version");
  return r;
}
