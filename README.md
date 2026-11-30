# NetIntel Edge API

> **Zero-proxy Cloudflare Edge API for Official RDAP Domain WHOIS, IP Ownership, Edge Geolocation & Full Parallel DNS Lookup**
>
> **Live Sandbox & Worker:** https://netintel-edge-api.jiratthapol.workers.dev
> **RapidAPI Hub ($0 / $9 / $29):** https://rapidapi.com/jiratthapol/api/netintel-whois-rdap-ip-geolocation-dns-lookup

## Endpoints

| Endpoint | Description |
| --- | --- |
| `GET /v1/whois?domain=stripe.com` | Official IANA RDAP Domain WHOIS (registrar, dates, `domainAgeDays`, `daysUntilExpiry`, nameservers, DNSSEC, abuse email) |
| `GET /v1/ip?ip=1.1.1.1` | RDAP IP ownership, CIDR blocks, country, organization & abuse contact |
| `GET /v1/myip` | Caller IP geolocation, ASN, timezone, colo & TLS version via Cloudflare Edge (`<5ms`) |
| `GET /v1/dns?domain=cloudflare.com&type=ALL` | Parallel DNS lookup (`A, AAAA, CNAME, MX, NS, TXT, CAA, SOA`) + DNS provider detection |
| `GET /v1/domain-intel?domain=stripe.com` | Unified RDAP WHOIS + Full DNS intelligence in 1 round-trip |
| `GET /health`, `GET /openapi.json` | Health check & OpenAPI 3.0.3 spec |

## Local Development & Tests

```bash
npm install
npm test
npm run dev
```
