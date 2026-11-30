import { ApiError, lookupDomainRdap, lookupIpRdap } from "./rdap.js";
import { lookupDns } from "./dns.js";
import { authenticateRequest, enforceRateLimit } from "./guard.js";
import { buildCacheKeyUrl, readCachedResponse, writeCachedResponse } from "./cache.js";
import { buildOpenApiSpec } from "../docs/openapi.js";

const API_VERSION = "1.0.0";
const CACHE_TTL_SECONDS = 300;

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-API-Key, X-RapidAPI-Key, X-RapidAPI-Host, X-RapidAPI-Proxy-Secret",
  "Access-Control-Expose-Headers": "X-Request-Id, X-Cache, X-Auth-Mode, X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset",
  "Access-Control-Max-Age": "86400",
};

function createRequestId() {
  return typeof crypto !== "undefined" && typeof crypto.randomUUID === "function"
    ? crypto.randomUUID().slice(0, 12)
    : Math.random().toString(36).slice(2, 14);
}

function jsonResponse(payload, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(payload, null, 2), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS_HEADERS, ...extraHeaders },
  });
}

export async function handleApiRequest(request, env = {}, ctx = {}, runtimeOpts = {}) {
  const requestId = createRequestId();
  const reqUrl = new URL(request.url);
  const path = reqUrl.pathname.replace(/\/+$/, "") || "/";

  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

  if (path === "/health" && request.method === "GET") {
    return jsonResponse({ ok: true, service: "netintel-edge-api", version: API_VERSION, runtime: runtimeOpts.runtime || "cloudflare-workers", timestamp: new Date().toISOString() }, 200, { "X-Request-Id": requestId });
  }

  if (path === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(reqUrl.origin), 200, { "X-Request-Id": requestId, "Cache-Control": "public, max-age=3600" });
  }

  const routes = new Set(["/v1/whois", "/v1/ip", "/v1/myip", "/v1/dns", "/v1/domain-intel"]);
  if (!routes.has(path)) return null;

  let rateHeaders = {};
  const startedAt = Date.now();

  try {
    if (request.method !== "GET") {
      throw new ApiError(405, "METHOD_NOT_ALLOWED", "Only GET is supported on this endpoint.");
    }
    const auth = authenticateRequest(request, env);
    rateHeaders = enforceRateLimit(auth, env);

    const cacheable = path !== "/v1/myip" && (reqUrl.searchParams.get("refresh") || "").toLowerCase() !== "true";
    const cacheKeyUrl = buildCacheKeyUrl(reqUrl);

    if (cacheable) {
      const cached = await readCachedResponse(cacheKeyUrl);
      if (cached) {
        const headers = new Headers(cached.headers);
        Object.entries(CORS_HEADERS).forEach(([k, v]) => headers.set(k, v));
        Object.entries(rateHeaders).forEach(([k, v]) => headers.set(k, v));
        headers.set("X-Cache", "HIT");
        headers.set("X-Request-Id", requestId);
        try {
          const parsed = await cached.json();
          if (parsed?.meta) { parsed.meta.cached = true; parsed.meta.requestId = requestId; }
          return new Response(JSON.stringify(parsed, null, 2), { status: cached.status, headers });
        } catch {
          return new Response(cached.body, { status: cached.status, headers });
        }
      }
    }

    let data;
    if (path === "/v1/whois") {
      data = await lookupDomainRdap(reqUrl.searchParams.get("domain"), { fetchImpl: runtimeOpts.fetchImpl });
    } else if (path === "/v1/ip") {
      data = await lookupIpRdap(reqUrl.searchParams.get("ip"), { fetchImpl: runtimeOpts.fetchImpl });
    } else if (path === "/v1/myip") {
      const cf = request.cf || {};
      const ip = request.headers.get("cf-connecting-ip") || (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "127.0.0.1";
      data = {
        ip,
        country: cf.country || null,
        region: cf.region || null,
        city: cf.city || null,
        continent: cf.continent || null,
        postalCode: cf.postalCode || null,
        latitude: cf.latitude || null,
        longitude: cf.longitude || null,
        timezone: cf.timezone || null,
        asn: cf.asn || null,
        asOrganization: cf.asOrganization || null,
        colo: cf.colo || null,
        httpProtocol: cf.httpProtocol || null,
        tlsVersion: cf.tlsVersion || null,
      };
    } else if (path === "/v1/dns") {
      data = await lookupDns(reqUrl.searchParams.get("domain"), reqUrl.searchParams.get("type") || "ALL", { fetchImpl: runtimeOpts.fetchImpl });
    } else if (path === "/v1/domain-intel") {
      const domain = reqUrl.searchParams.get("domain");
      const [whois, dns] = await Promise.all([
        lookupDomainRdap(domain, { fetchImpl: runtimeOpts.fetchImpl }),
        lookupDns(domain, "ALL", { fetchImpl: runtimeOpts.fetchImpl }),
      ]);
      data = { domain: whois.domain, whois, dns };
    }

    const res = jsonResponse(
      { ok: true, data, meta: { requestId, cached: false, durationMs: Date.now() - startedAt, timestamp: new Date().toISOString() } },
      200,
      { ...rateHeaders, "X-Cache": "MISS", "X-Request-Id": requestId, "Cache-Control": path === "/v1/myip" ? "no-store" : `public, max-age=${CACHE_TTL_SECONDS}` }
    );
    if (path !== "/v1/myip") await writeCachedResponse(cacheKeyUrl, res, CACHE_TTL_SECONDS, ctx);
    return res;
  } catch (err) {
    if (err instanceof ApiError) {
      const extra = { ...rateHeaders, ...(err.details?.headers || {}), "X-Request-Id": requestId };
      const cleanDetails = { ...err.details };
      delete cleanDetails.headers;
      return jsonResponse({ ok: false, error: { code: err.code, message: err.message, ...(Object.keys(cleanDetails).length ? { details: cleanDetails } : {}) }, meta: { requestId, timestamp: new Date().toISOString() } }, err.status, extra);
    }
    return jsonResponse({ ok: false, error: { code: "INTERNAL_ERROR", message: "Unexpected edge error." }, meta: { requestId, timestamp: new Date().toISOString() } }, 500, { ...rateHeaders, "X-Request-Id": requestId });
  }
}
