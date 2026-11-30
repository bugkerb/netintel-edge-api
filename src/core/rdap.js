/**
 * Official IANA RDAP (Registration Data Access Protocol) Domain & IP Lookup Engine.
 * Zero-proxy structured replacement for legacy port-43 WHOIS.
 */

const DOMAIN_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6_RE = /^[0-9a-f:]+$/i;

export class ApiError extends Error {
  constructor(status, code, message, details = {}) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export function normalizeDomain(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new ApiError(400, "MISSING_DOMAIN", "Parameter 'domain' is required.");
  }
  let cleaned = raw.trim().toLowerCase();
  cleaned = cleaned.replace(/^https?:\/\//, "").split(/[/?#]/)[0].replace(/\.$/, "");
  if (cleaned.startsWith("www.")) cleaned = cleaned.slice(4);
  if (!cleaned || cleaned.length > 253 || !DOMAIN_RE.test(cleaned)) {
    throw new ApiError(400, "INVALID_DOMAIN", "Provided value is not a valid public domain name.");
  }
  return cleaned;
}

export function validateIp(raw) {
  if (typeof raw !== "string" || !raw.trim()) {
    throw new ApiError(400, "MISSING_IP", "Parameter 'ip' is required.");
  }
  const ip = raw.trim();
  if (IPV4_RE.test(ip)) {
    const octets = ip.split(".").map((n) => Number.parseInt(n, 10));
    if (octets.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      throw new ApiError(400, "INVALID_IP", "Invalid IPv4 address.");
    }
    const isPrivate =
      octets[0] === 0 ||
      octets[0] === 10 ||
      octets[0] === 127 ||
      (octets[0] === 169 && octets[1] === 254) ||
      (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) ||
      (octets[0] === 192 && octets[1] === 168) ||
      (octets[0] === 100 && octets[1] >= 64 && octets[1] <= 127) ||
      octets[0] >= 224;
    return { ip, version: 4, isPrivate };
  }
  if (ip.includes(":") && IPV6_RE.test(ip) && ip.length <= 45) {
    const lower = ip.toLowerCase();
    const isPrivate = lower === "::1" || lower === "::" || lower.startsWith("fe80:") || lower.startsWith("fc") || lower.startsWith("fd");
    return { ip: lower, version: 6, isPrivate };
  }
  throw new ApiError(400, "INVALID_IP", "Provided value must be a valid IPv4 or IPv6 address.");
}

/**
 * Extracts fn (name) and email from RDAP vcardArray.
 * @param {Array} vcardArray
 */
function parseVcard(vcardArray) {
  const out = { name: null, email: null, tel: null };
  if (!Array.isArray(vcardArray) || !Array.isArray(vcardArray[1])) return out;
  for (const prop of vcardArray[1]) {
    if (!Array.isArray(prop) || prop.length < 4) continue;
    const key = String(prop[0] || "").toLowerCase();
    const val = prop[3];
    if (key === "fn" && typeof val === "string" && !out.name) out.name = val.trim();
    else if (key === "email" && typeof val === "string" && !out.email) out.email = val.trim();
    else if (key === "tel" && typeof val === "string" && !out.tel) out.tel = val.trim();
  }
  return out;
}

/**
 * Recursively collects RDAP entities by role.
 * @param {Array} entities
 */
function extractEntities(entities) {
  let registrar = null;
  let abuseEmail = null;
  let organization = null;

  const visit = (list) => {
    if (!Array.isArray(list)) return;
    for (const ent of list) {
      if (!ent || typeof ent !== "object") continue;
      const roles = Array.isArray(ent.roles) ? ent.roles.map((r) => String(r).toLowerCase()) : [];
      const card = parseVcard(ent.vcardArray);

      if (roles.includes("registrar") && !registrar) {
        registrar = card.name || ent.handle || null;
      }
      if (roles.includes("abuse") && !abuseEmail && card.email) {
        abuseEmail = card.email;
      }
      if ((roles.includes("registrant") || roles.includes("administrative") || roles.includes("technical")) && !organization && card.name) {
        organization = card.name;
      }
      if (!abuseEmail && card.email && card.email.toLowerCase().includes("abuse")) {
        abuseEmail = card.email;
      }
      if (Array.isArray(ent.entities)) visit(ent.entities);
    }
  };
  visit(entities);
  return { registrar, abuseEmail, organization };
}

/**
 * Queries official IANA RDAP bootstrap (`https://rdap.org/domain/<domain>`).
 * @param {string} rawDomain
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function lookupDomainRdap(rawDomain, options = {}) {
  const domain = normalizeDomain(rawDomain);
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 6000;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("RDAP_TIMEOUT"), timeoutMs);

  try {
    const res = await fetchImpl(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        Accept: "application/rdap+json, application/json",
        "User-Agent": "NetIntelEdge/1.0 (+https://github.com/bugkerb/netintel-edge-api)",
      },
    });

    if (res.status === 404) {
      return {
        domain,
        registered: false,
        registrar: null,
        dates: { created: null, updated: null, expires: null },
        domainAgeDays: null,
        daysUntilExpiry: null,
        nameservers: [],
        dnssecSigned: null,
        status: [],
        abuseEmail: null,
      };
    }

    if (!res.ok) {
      throw new ApiError(502, "RDAP_UPSTREAM_ERROR", `RDAP registry returned HTTP ${res.status} for '${domain}'.`, {
        upstreamStatus: res.status,
      });
    }

    const data = await res.json();
    const events = Array.isArray(data.events) ? data.events : [];
    const findEvent = (actions) => {
      const ev = events.find((e) => actions.includes(String(e.eventAction || "").toLowerCase()));
      return ev?.eventDate || null;
    };

    const created = findEvent(["registration"]);
    const updated = findEvent(["last changed", "last update of rdap database"]);
    const expires = findEvent(["expiration"]);

    const nowMs = Date.now();
    const createdMs = created ? Date.parse(created) : Number.NaN;
    const expiresMs = expires ? Date.parse(expires) : Number.NaN;

    const domainAgeDays = Number.isFinite(createdMs) ? Math.max(0, Math.floor((nowMs - createdMs) / 86_400_000)) : null;
    const daysUntilExpiry = Number.isFinite(expiresMs) ? Math.floor((expiresMs - nowMs) / 86_400_000) : null;

    const nameservers = Array.isArray(data.nameservers)
      ? data.nameservers
          .map((ns) => String(ns.ldhName || "").toLowerCase().replace(/\.$/, ""))
          .filter(Boolean)
      : [];

    const { registrar, abuseEmail } = extractEntities(data.entities);
    const dnssecSigned = typeof data.secureDNS?.delegationSigned === "boolean" ? data.secureDNS.delegationSigned : null;

    return {
      domain: String(data.ldhName || domain).toLowerCase(),
      registered: true,
      handle: data.handle || null,
      registrar,
      dates: { created, updated, expires },
      domainAgeDays,
      daysUntilExpiry,
      nameservers,
      dnssecSigned,
      status: Array.isArray(data.status) ? data.status : [],
      abuseEmail,
    };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (controller.signal.aborted) {
      throw new ApiError(504, "RDAP_TIMEOUT", `RDAP lookup timed out after ${timeoutMs}ms.`);
    }
    throw new ApiError(502, "RDAP_FETCH_ERROR", `RDAP lookup failed: ${err?.message || "network error"}`);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Queries official IANA RDAP IP registry (`https://rdap.org/ip/<ip>`).
 * @param {string} rawIp
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number }} [options]
 */
export async function lookupIpRdap(rawIp, options = {}) {
  const { ip, version, isPrivate } = validateIp(rawIp);
  if (isPrivate) {
    return {
      ip,
      version,
      isPrivate: true,
      network: null,
      country: null,
      organization: "Private / Reserved Range (RFC 1918 / Loopback)",
      abuseEmail: null,
      status: ["private"],
    };
  }

  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 6000;
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort("RDAP_TIMEOUT"), timeoutMs);

  try {
    const res = await fetchImpl(`https://rdap.org/ip/${encodeURIComponent(ip)}`, {
      method: "GET",
      redirect: "follow",
      signal: controller.signal,
      headers: {
        Accept: "application/rdap+json, application/json",
        "User-Agent": "NetIntelEdge/1.0 (+https://github.com/bugkerb/netintel-edge-api)",
      },
    });

    if (!res.ok) {
      throw new ApiError(502, "RDAP_IP_ERROR", `RDAP IP registry returned HTTP ${res.status}.`, {
        upstreamStatus: res.status,
      });
    }

    const data = await res.json();
    const { organization, abuseEmail } = extractEntities(data.entities);
    const cidrs = Array.isArray(data.cidr0_cidrs)
      ? data.cidr0_cidrs.map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`)
      : [];

    const events = Array.isArray(data.events) ? data.events : [];
    const registered = events.find((e) => e.eventAction === "registration")?.eventDate || null;
    const lastChanged = events.find((e) => e.eventAction === "last changed")?.eventDate || null;

    return {
      ip,
      version,
      isPrivate: false,
      handle: data.handle || null,
      network: {
        name: data.name || null,
        type: data.type || null,
        startAddress: data.startAddress || null,
        endAddress: data.endAddress || null,
        cidrs,
        parentHandle: data.parentHandle || null,
      },
      country: data.country || null,
      organization: organization || data.name || null,
      abuseEmail,
      dates: { registered, lastChanged },
      status: Array.isArray(data.status) ? data.status : [],
    };
  } catch (err) {
    if (err instanceof ApiError) throw err;
    if (controller.signal.aborted) {
      throw new ApiError(504, "RDAP_TIMEOUT", `RDAP IP lookup timed out after ${timeoutMs}ms.`);
    }
    throw new ApiError(502, "RDAP_FETCH_ERROR", `RDAP IP lookup failed: ${err?.message || "network error"}`);
  } finally {
    clearTimeout(timer);
  }
}
