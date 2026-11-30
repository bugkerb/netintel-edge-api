const MEMORY_CACHE = new Map();

export function buildCacheKeyUrl(reqUrl) {
  const sorted = new URLSearchParams();
  for (const key of Array.from(reqUrl.searchParams.keys()).filter((k) => k !== "refresh").sort()) {
    sorted.set(key, (reqUrl.searchParams.get(key) || "").trim().toLowerCase());
  }
  return `https://cache.netintel.edge${reqUrl.pathname}?${sorted.toString()}`;
}

export async function readCachedResponse(cacheKeyUrl) {
  if (typeof caches !== "undefined" && caches.default) {
    try {
      const hit = await caches.default.match(new Request(cacheKeyUrl));
      if (hit) return hit;
    } catch {}
  }
  const mem = MEMORY_CACHE.get(cacheKeyUrl);
  if (mem && Date.now() < mem.expiresAt) {
    return new Response(mem.body, { status: mem.status, headers: new Headers(mem.headers) });
  }
  MEMORY_CACHE.delete(cacheKeyUrl);
  return null;
}

export async function writeCachedResponse(cacheKeyUrl, response, ttlSeconds = 300, ctx = {}) {
  const bodyText = await response.clone().text();
  const headersObj = {};
  response.headers.forEach((v, k) => { headersObj[k] = v; });
  headersObj["Cache-Control"] = `public, max-age=${ttlSeconds}`;
  if (typeof caches !== "undefined" && caches.default) {
    const p = caches.default.put(new Request(cacheKeyUrl), new Response(bodyText, { status: response.status, headers: headersObj })).catch(() => {});
    if (typeof ctx?.waitUntil === "function") ctx.waitUntil(p);
    else await p;
  }
  if (MEMORY_CACHE.size >= 300) {
    const first = MEMORY_CACHE.keys().next().value;
    if (first) MEMORY_CACHE.delete(first);
  }
  MEMORY_CACHE.set(cacheKeyUrl, { body: bodyText, status: response.status, headers: headersObj, expiresAt: Date.now() + ttlSeconds * 1000 });
}

export function clearMemoryCache() {
  MEMORY_CACHE.clear();
}
