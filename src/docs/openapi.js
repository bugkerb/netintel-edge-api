export function buildOpenApiSpec(serverUrl = "https://netintel-edge-api.jiratthapol.workers.dev") {
  const errRef = {
    400: { description: "Invalid domain or IP parameter" },
    401: { description: "Invalid API key or RapidAPI proxy secret" },
    429: { description: "Rate limit exceeded" },
  };
  return {
    openapi: "3.0.3",
    info: {
      title: "NetIntel Edge API — WHOIS/RDAP, IP Lookup, Geolocation & DNS Records",
      version: "1.0.0",
      description:
        "Zero-proxy Cloudflare Edge API for official IANA RDAP Domain WHOIS (registrar, domain age, expiry, nameservers, DNSSEC), IP network/CIDR/org ownership, real-time edge IP geolocation (/v1/myip), and full parallel DNS record lookup (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA).",
      contact: { name: "NetIntel Edge Support", url: "https://github.com/bugkerb/netintel-edge-api" },
      license: { name: "MIT" },
    },
    servers: [{ url: serverUrl, description: "Production Cloudflare Edge Endpoint" }],
    security: [{ RapidAPIKey: [] }, { DirectApiKey: [] }],
    paths: {
      "/health": {
        get: { summary: "Health Check", operationId: "getHealth", security: [], responses: { 200: { description: "OK" } } },
      },
      "/v1/whois": {
        get: {
          summary: "Domain WHOIS / RDAP Lookup (Registrar, Age, Expiry, DNSSEC)",
          operationId: "getDomainWhois",
          parameters: [
            { name: "domain", in: "query", required: true, schema: { type: "string", example: "stripe.com" } },
            { name: "refresh", in: "query", required: false, schema: { type: "boolean", default: false } },
          ],
          responses: { 200: { description: "RDAP domain intelligence" }, ...errRef },
        },
      },
      "/v1/ip": {
        get: {
          summary: "IP Network Ownership, CIDR, Country & Abuse Contact (RDAP)",
          operationId: "getIpIntel",
          parameters: [
            { name: "ip", in: "query", required: true, schema: { type: "string", example: "1.1.1.1" } },
            { name: "refresh", in: "query", required: false, schema: { type: "boolean", default: false } },
          ],
          responses: { 200: { description: "RDAP IP network report" }, ...errRef },
        },
      },
      "/v1/myip": {
        get: {
          summary: "Caller IP Geolocation, ASN, Timezone & TLS Metadata (Edge <5ms)",
          operationId: "getCallerIpGeo",
          responses: { 200: { description: "Caller IP geolocation & network metadata" }, ...errRef },
        },
      },
      "/v1/dns": {
        get: {
          summary: "Full Parallel DNS Lookup (A, AAAA, CNAME, MX, NS, TXT, CAA, SOA)",
          operationId: "getDnsRecords",
          parameters: [
            { name: "domain", in: "query", required: true, schema: { type: "string", example: "cloudflare.com" } },
            {
              name: "type",
              in: "query",
              required: false,
              schema: { type: "string", enum: ["ALL", "A", "AAAA", "CNAME", "MX", "NS", "TXT", "CAA", "SOA"], default: "ALL" },
            },
            { name: "refresh", in: "query", required: false, schema: { type: "boolean", default: false } },
          ],
          responses: { 200: { description: "DNS records & DNS provider" }, ...errRef },
        },
      },
      "/v1/domain-intel": {
        get: {
          summary: "All-in-One Domain Intelligence (RDAP WHOIS + Full DNS in 1 Call)",
          operationId: "getDomainIntel",
          parameters: [
            { name: "domain", in: "query", required: true, schema: { type: "string", example: "stripe.com" } },
            { name: "refresh", in: "query", required: false, schema: { type: "boolean", default: false } },
          ],
          responses: { 200: { description: "Unified WHOIS + DNS intelligence" }, ...errRef },
        },
      },
    },
    components: {
      securitySchemes: {
        RapidAPIKey: { type: "apiKey", in: "header", name: "X-RapidAPI-Key" },
        DirectApiKey: { type: "apiKey", in: "header", name: "X-API-Key" },
      },
    },
  };
}
