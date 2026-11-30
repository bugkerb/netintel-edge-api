import test, { before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { resolve, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const projectRoot = resolve(__dirname, "..");
const PORT = 18811;
const BASE_URL = `http://127.0.0.1:${PORT}`;

let proc = null;

async function waitForReady(url, timeoutMs = 25000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try { if ((await fetch(`${url}/health`)).ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 300));
  }
  throw new Error("wrangler dev failed to start");
}

before(async () => {
  const bin = resolve(projectRoot, "node_modules/.bin/wrangler");
  proc = spawn(bin, ["dev", "--ip", "127.0.0.1", "--port", String(PORT), "--log-level", "error"], {
    cwd: projectRoot,
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, WRANGLER_SEND_METRICS: "false" },
  });
  await waitForReady(BASE_URL);
});

after(() => {
  if (proc && !proc.killed) proc.kill("SIGTERM");
});

test("Workerd serves /health, /openapi.json, /v1/myip, and static landing /", async () => {
  const h = await (await fetch(`${BASE_URL}/health`)).json();
  assert.equal(h.service, "netintel-edge-api");
  const myip = await (await fetch(`${BASE_URL}/v1/myip`)).json();
  assert.equal(myip.ok, true);
  assert.ok(myip.data.ip);
  const html = await (await fetch(`${BASE_URL}/`)).text();
  assert.match(html, /NetIntel Edge API/);
});

test("Live RDAP WHOIS + DNS: stripe.com + cache HIT", async () => {
  const r1 = await fetch(`${BASE_URL}/v1/domain-intel?domain=stripe.com`);
  assert.equal(r1.status, 200);
  const j1 = await r1.json();
  assert.equal(j1.ok, true);
  assert.equal(j1.data.whois.registered, true);
  assert.ok(j1.data.whois.domainAgeDays > 3000);
  assert.ok(j1.data.dns.records.A.length >= 1);

  const r2 = await fetch(`${BASE_URL}/v1/domain-intel?domain=stripe.com`);
  assert.equal(r2.headers.get("X-Cache"), "HIT");
});

test("Live RDAP IP Lookup: 1.1.1.1 & private IP 127.0.0.1", async () => {
  const pub = await (await fetch(`${BASE_URL}/v1/ip?ip=1.1.1.1`)).json();
  assert.equal(pub.ok, true);
  assert.equal(pub.data.isPrivate, false);
  assert.ok(pub.data.network.startAddress);

  const priv = await (await fetch(`${BASE_URL}/v1/ip?ip=127.0.0.1`)).json();
  assert.equal(priv.ok, true);
  assert.equal(priv.data.isPrivate, true);
});
