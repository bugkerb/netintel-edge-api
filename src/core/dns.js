import { normalizeDomain } from "./rdap.js";

const DOH_ENDPOINTS = [
  "https://cloudflare-dns.com/dns-query",
  "https://dns.google/resolve",
];

const SUPPORTED_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA"];

const DNS_PROVIDERS = [
  { name: "Cloudflare DNS", pattern: /\.ns\.cloudflare\.com$/i },
  { name: "AWS Route 53", pattern: /\.awsdns-\d+\./i },
  { name: "Google Cloud DNS", pattern: /\.googledomains\.com$|\.ns-cloud-.*\.googledomains\.com$|^ns-cloud-/i },
  { name: "NS1", pattern: /\.p\d+\.nsone\.net$/i },
  { name: "GoDaddy DNS", pattern: /\.domaincontrol\.com$/i },
  { name: "Namecheap DNS", pattern: /\.registrar-servers\.com$/i },
  { name: "DigitalOcean DNS", pattern: /\.digitalocean\.com$/i },
  { name: "Vercel DNS", pattern: /\.vercel-dns\.com$/i },
  { name: "Netlify DNS", pattern: /\.nsone\.net$/i },
  { name: "Azure DNS", pattern: /\.azure-dns\./i },
  { name: "Akamai Edge DNS", pattern: /\.akam\.net$/i },
];

async function queryDohSingle(domain, type, options = {}) {
  const fetchImpl = options.fetchImpl ?? fetch;
  const timeoutMs = options.timeoutMs ?? 4000;

  for (const endpoint of DOH_ENDPOINTS) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort("DOH_TIMEOUT"), timeoutMs);
    try {
      const url = `${endpoint}?name=${encodeURIComponent(domain)}&type=${encodeURIComponent(type)}`;
      const res = await fetchImpl(url, {
        method: "GET",
        signal: controller.signal,
        headers: { Accept: "application/dns-json", "User-Agent": "NetIntelEdge/1.0" },
      });
      if (!res.ok) continue;
      const json = await res.json();
      const answers = Array.isArray(json.Answer) ? json.Answer : [];
      return answers.map((a) => ({
        name: String(a.name || "").replace(/\.$/, ""),
        ttl: a.TTL ?? null,
        data: String(a.data || "").replace(/^"|"$/g, ""),
      }));
    } catch {
      // try fallback endpoint
    } finally {
      clearTimeout(timer);
    }
  }
  return [];
}

export function detectDnsProvider(nsList) {
  for (const ns of nsList) {
    const clean = String(ns || "").toLowerCase().replace(/\.$/, "");
    for (const sig of DNS_PROVIDERS) {
      if (sig.pattern.test(clean)) return sig.name;
    }
  }
  return nsList.length > 0 ? "Custom / Other DNS" : null;
}

/**
 * Resolves one or all DNS record types in parallel via Cloudflare DoH.
 * @param {string} rawDomain
 * @param {string} [typeParam]
 * @param {{ fetchImpl?: typeof fetch }} [options]
 */
export async function lookupDns(rawDomain, typeParam = "ALL", options = {}) {
  const domain = normalizeDomain(rawDomain);
  const reqType = String(typeParam || "ALL").toUpperCase().trim();
  const typesToQuery = reqType === "ALL" ? SUPPORTED_TYPES : SUPPORTED_TYPES.includes(reqType) ? [reqType] : ["A", "AAAA", "MX", "NS", "TXT"];

  const entries = await Promise.all(
    typesToQuery.map(async (t) => [t, await queryDohSingle(domain, t, options)])
  );

  const records = Object.fromEntries(entries);
  const nsHosts = (records.NS || []).map((r) => r.data.replace(/\.$/, "").toLowerCase());

  return {
    domain,
    typesQueried: typesToQuery,
    dnsProvider: detectDnsProvider(nsHosts),
    records,
  };
}
