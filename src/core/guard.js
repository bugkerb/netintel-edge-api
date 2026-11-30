import { ApiError } from "./rdap.js";

const PLAN_LIMITS_PER_MIN = { DEMO: 15, BASIC: 30, PRO: 120, ULTRA: 600, MEGA: 1200 };
const rateBuckets = new Map();

export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const maxLen = Math.max(a.length, b.length);
  let diff = a.length ^ b.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (i < a.length ? a.charCodeAt(i) : 0) ^ (i < b.length ? b.charCodeAt(i) : 0);
  }
  return diff === 0;
}

export function authenticateRequest(request, env = {}) {
  const rapidSecret = env.RAPIDAPI_PROXY_SECRET || "";
  const directKeys = (env.API_KEYS || "")
    .split(",")
    .map((e) => e.trim())
    .filter(Boolean)
    .map((e) => {
      const idx = e.indexOf(":");
      return idx > 0 ? { key: e.slice(0, idx).trim(), plan: e.slice(idx + 1).trim().toUpperCase() || "PRO" } : { key: e, plan: "PRO" };
    });

  const requireAuth = String(env.REQUIRE_AUTH || "").toLowerCase() === "true";
  const allowPublicDemo = String(env.ALLOW_PUBLIC_DEMO || "true").toLowerCase() !== "false";

  const providedRapid = request.headers.get("x-rapidapi-proxy-secret");
  if (providedRapid !== null) {
    if (rapidSecret && timingSafeEqual(providedRapid, rapidSecret)) {
      const plan = (request.headers.get("x-rapidapi-subscription") || "BASIC").toUpperCase();
      return {
        authenticated: true,
        mode: "rapidapi",
        plan: PLAN_LIMITS_PER_MIN[plan] ? plan : "BASIC",
        subject: `rapid:${request.headers.get("x-rapidapi-user") || "user"}`,
      };
    }
    throw new ApiError(401, "INVALID_RAPIDAPI_SECRET", "Invalid X-RapidAPI-Proxy-Secret header.");
  }

  const authHeader = request.headers.get("authorization") || "";
  const bearer = authHeader.toLowerCase().startsWith("bearer ") ? authHeader.slice(7).trim() : null;
  const key = request.headers.get("x-api-key") || bearer;
  if (key !== null) {
    for (const entry of directKeys) {
      if (timingSafeEqual(key, entry.key)) {
        return { authenticated: true, mode: "direct_key", plan: PLAN_LIMITS_PER_MIN[entry.plan] ? entry.plan : "PRO", subject: `key:${entry.key.slice(0, 8)}` };
      }
    }
    throw new ApiError(401, "INVALID_API_KEY", "Invalid API key supplied.");
  }

  if (requireAuth || !allowPublicDemo) {
    throw new ApiError(401, "UNAUTHORIZED", "Missing credentials.");
  }

  const ip = request.headers.get("cf-connecting-ip") || (request.headers.get("x-forwarded-for") || "").split(",")[0].trim() || "local";
  return { authenticated: false, mode: "public_demo", plan: "DEMO", subject: `ip:${ip}` };
}

export function enforceRateLimit(auth, env = {}, nowMs = Date.now()) {
  const custom = auth.mode === "public_demo" ? Number.parseInt(env.DEMO_RATE_LIMIT_PER_MIN || "", 10) : Number.parseInt(env.AUTH_RATE_LIMIT_PER_MIN || "", 10);
  const limit = Number.isFinite(custom) && custom > 0 ? custom : PLAN_LIMITS_PER_MIN[auth.plan] || 15;
  const windowId = Math.floor(nowMs / 60000);
  const resetEpochSec = (windowId + 1) * 60;
  const bucketKey = `${auth.subject}:${windowId}`;
  if (rateBuckets.size >= 5000) {
    for (const [k, v] of rateBuckets.entries()) if (v.windowId < windowId) rateBuckets.delete(k);
  }
  const cur = rateBuckets.get(bucketKey) || { count: 0, windowId };
  cur.count += 1;
  rateBuckets.set(bucketKey, cur);
  const headers = {
    "X-RateLimit-Limit": String(limit),
    "X-RateLimit-Remaining": String(Math.max(0, limit - cur.count)),
    "X-RateLimit-Reset": String(resetEpochSec),
    "X-Auth-Mode": auth.mode,
  };
  if (cur.count > limit) {
    const retryAfter = Math.max(1, resetEpochSec - Math.floor(nowMs / 1000));
    throw new ApiError(429, "RATE_LIMIT_EXCEEDED", `Rate limit exceeded (${limit} req/min).`, {
      headers: { ...headers, "Retry-After": String(retryAfter) },
    });
  }
  return headers;
}

export function resetRateLimitStore() {
  rateBuckets.clear();
}
