import test from "node:test";
import assert from "node:assert/strict";

import { lookupDomainRdap, lookupIpRdap, normalizeDomain, validateIp } from "../src/core/rdap.js";
import { detectDnsProvider, lookupDns } from "../src/core/dns.js";
import { authenticateRequest, resetRateLimitStore } from "../src/core/guard.js";
import { clearMemoryCache } from "../src/core/cache.js";
import { handleApiRequest } from "../src/core/handlers.js";

test("Domain & IP validators normalize cleanly and classify private IPs", () => {
  assert.equal(normalizeDomain("https://www.Stripe.com/docs"), "stripe.com");
  assert.throws(() => normalizeDomain("not a domain"));

  assert.equal(validateIp("1.1.1.1").isPrivate, false);
  assert.equal(validateIp("192.168.1.5").isPrivate, true);
  assert.equal(validateIp("::1").isPrivate, true);
  assert.throws(() => validateIp("999.1.1.1"));
});

test("RDAP domain & IP parsers extract registrar, age, expiry, nameservers, and abuse email", async () => {
  const mockRdap = async (url) => {
    if (url.includes("/domain/")) {
      return new Response(JSON.stringify({
        ldhName: "acme.com",
        handle: "DOM-123",
        status: ["client transfer prohibited"],
        events: [
          { eventAction: "registration", eventDate: "2020-01-01T00:00:00Z" },
          { eventAction: "expiration", eventDate: "2030-01-01T00:00:00Z" },
        ],
        nameservers: [{ ldhName: "aria.ns.cloudflare.com" }],
        secureDNS: { delegationSigned: true },
        entities: [
          {
            roles: ["registrar"],
            vcardArray: ["vcard", [["fn", {}, "text", "Cloudflare Registrar"]]],
            entities: [{ roles: ["abuse"], vcardArray: ["vcard", [["email", {}, "text", "abuse@cloudflare.com"]]] }],
          },
        ],
      }));
    }
    return new Response(JSON.stringify({
      handle: "NET-1-1-1-0",
      name: "APNIC-LABS",
      country: "AU",
      startAddress: "1.1.1.0",
      endAddress: "1.1.1.255",
      cidr0_cidrs: [{ v4prefix: "1.1.1.0", length: 24 }],
      entities: [{ roles: ["abuse"], vcardArray: ["vcard", [["fn", {}, "text", "Cloudflare"], ["email", {}, "text", "abuse@apnic.net"]]] }],
    }));
  };

  const dom = await lookupDomainRdap("acme.com", { fetchImpl: mockRdap });
  assert.equal(dom.registered, true);
  assert.equal(dom.registrar, "Cloudflare Registrar");
  assert.equal(dom.abuseEmail, "abuse@cloudflare.com");
  assert.equal(dom.dnssecSigned, true);
  assert.ok(dom.domainAgeDays > 1000);

  const ip = await lookupIpRdap("1.1.1.1", { fetchImpl: mockRdap });
  assert.equal(ip.country, "AU");
  assert.deepEqual(ip.network.cidrs, ["1.1.1.0/24"]);
  assert.equal(ip.abuseEmail, "abuse@apnic.net");
});

test("DNS lookup detects provider and router serves /v1/myip, /openapi.json, and auth guard", async () => {
  resetRateLimitStore();
  clearMemoryCache();
  assert.equal(detectDnsProvider(["aria.ns.cloudflare.com"]), "Cloudflare DNS");
  assert.equal(detectDnsProvider(["ns-123.awsdns-45.org"]), "AWS Route 53");

  const dns = await lookupDns("acme.com", "NS", {
    fetchImpl: async () => new Response(JSON.stringify({ Answer: [{ name: "acme.com.", TTL: 300, data: "aria.ns.cloudflare.com." }] })),
  });
  assert.equal(dns.dnsProvider, "Cloudflare DNS");

  const myipRes = await handleApiRequest(new Request("https://api.test/v1/myip", { headers: { "cf-connecting-ip": "203.0.113.5" } }));
  assert.equal(myipRes.status, 200);
  const myip = await myipRes.json();
  assert.equal(myip.data.ip, "203.0.113.5");

  assert.throws(() => authenticateRequest(new Request("https://api.test/v1/myip"), { REQUIRE_AUTH: "true", RAPIDAPI_PROXY_SECRET: "s" }));
});
