import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import reporter, { match } from "../src/reporter.js";
import firewall, { resetCache } from "../src/worker.js";

function makeEnv(extra = {}) {
  const store = new Map();
  return {
    store,
    REPORT_ENABLED: "true",
    ABUSEIPDB_API_KEY: "k",
    REPORTED: {
      async get(key) {
        return store.get(key) ?? null;
      },
      async put(key, value) {
        store.set(key, value);
      },
    },
    ...extra,
  };
}

const send = (env, ip, path, status = 404) =>
  reporter.fetch(new Request("https://reporter/", { method: "POST", body: JSON.stringify({ ip, path, status }) }), env);

const api = (t, status = 200) => t.mock.method(globalThis, "fetch", async () => new Response("{}", { status }));

beforeEach(resetCache);

test("matches probes but not ordinary failures", () => {
  for (const path of ["/.env", "/app/.ENV.local", "/.git/config", "/wp-config.php.bak", "/xmlrpc.php"]) {
    assert.ok(match(path, 404), path);
  }
  for (const path of ["/", "/missing.html", "/favicon.ico", "/environment", "/.well-known/security.txt"]) {
    assert.equal(match(path, 404), undefined, path);
  }
  assert.equal(match("/.env", 200), undefined);
  assert.equal(match("/wp-login.php", 403), undefined);
});

test("reports once a day without naming the site", async (t) => {
  const env = makeEnv();
  const mock = api(t);
  await send(env, "203.0.113.9", "/.env");
  await send(env, "203.0.113.9", "/.git/config");
  assert.equal(mock.mock.callCount(), 1);
  const [url, init] = mock.mock.calls[0].arguments;
  assert.equal(url, "https://api.abuseipdb.com/api/v2/report");
  assert.equal(init.body.get("ip"), "203.0.113.9");
  assert.equal(init.body.get("categories"), "15,21");
  assert.equal(init.body.get("comment"), "Web probe: environment file probe");
});

test("only logs unless reporting is enabled with a key", async (t) => {
  const mock = api(t);
  await send(makeEnv({ REPORT_ENABLED: "false" }), "203.0.113.10", "/.env");
  await send(makeEnv({ ABUSEIPDB_API_KEY: undefined }), "203.0.113.11", "/.env");
  assert.equal(mock.mock.callCount(), 0);
});

test("retries later after an API error, not after a 429", async (t) => {
  const env = makeEnv();
  api(t, 500);
  await send(env, "203.0.113.12", "/.env");
  assert.equal(env.store.size, 0);
  t.mock.restoreAll();
  api(t, 429);
  await send(env, "203.0.113.12", "/.env");
  assert.equal(env.store.size, 1);
});

test("firewall forwards failed requests without query strings, except allowlisted ones", async (t) => {
  t.mock.method(globalThis, "fetch", async (req) => new Response("x", { status: req.url.includes(".env") ? 404 : 200 }));
  const sent = [];
  const waiting = [];
  const env = {
    ALLOWLIST: "198.51.100.0/24",
    BLOCKLIST: { async get() { return null; } },
    REPORTER: { async fetch(url, init) { sent.push(JSON.parse(init.body)); } },
  };
  const ctx = { passThroughOnException() {}, waitUntil: (p) => waiting.push(p) };
  const visit = (ip, path) =>
    firewall.fetch(new Request(`https://site.example${path}`, { headers: { "CF-Connecting-IP": ip } }), env, ctx);

  await visit("203.0.113.9", "/.env?token=secret");
  await visit("203.0.113.9", "/");
  await visit("198.51.100.7", "/.env");
  await Promise.all(waiting);
  assert.deepEqual(sent, [{ ip: "203.0.113.9", path: "/.env", status: 404 }]);
});

const capiFetch = (t, signalStatus = () => 200) => {
  const calls = [];
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const path = new URL(url).pathname;
    calls.push({ path, init });
    if (path.endsWith("/login")) return Response.json({ token: "tok" });
    return new Response("{}", { status: path.endsWith("/signals") ? signalStatus() : 200 });
  });
  return calls;
};
const crowdsecOnly = () => makeEnv({ REPORT_ENABLED: "false", CROWDSEC_ENABLED: "true" });

test("registers once with CrowdSec, then sends signals", async (t) => {
  const env = crowdsecOnly();
  const calls = capiFetch(t);
  await send(env, "203.0.113.20", "/.env");
  await send(env, "203.0.113.21", "/.git/config");
  await send(env, "203.0.113.20", "/.env");
  assert.deepEqual(calls.map((c) => c.path), ["/v3/watchers", "/v3/watchers/login", "/v3/signals", "/v3/signals"]);
  const [signal] = JSON.parse(calls[2].init.body);
  assert.deepEqual(signal.source, { scope: "ip", value: "203.0.113.20" });
  assert.equal(signal.scenario, "custom/http-env-probe");
  assert.match(signal.created_at, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+0000$/);
  assert.equal(calls[2].init.headers.Authorization, "tok");
});

test("logs in again when CrowdSec rejects the token", async (t) => {
  const env = crowdsecOnly();
  const statuses = [401, 200];
  const calls = capiFetch(t, () => statuses.shift());
  await send(env, "203.0.113.22", "/.env");
  assert.equal(calls.filter((c) => c.path.endsWith("/login")).length, 2);
  assert.ok(env.store.has("crowdsec:203.0.113.22"));
});

test("a CrowdSec failure does not stop the AbuseIPDB report", async (t) => {
  const env = makeEnv({ CROWDSEC_ENABLED: "true" });
  t.mock.method(globalThis, "fetch", async (url) => new Response("{}", { status: url.includes("abuseipdb") ? 200 : 500 }));
  await send(env, "203.0.113.23", "/.env");
  assert.ok(env.store.has("reported:203.0.113.23"));
  assert.ok(!env.store.has("crowdsec:203.0.113.23"));
  assert.ok(!env.store.has("crowdsec-machine"));
});

test("sends CrowdSec nothing unless enabled", async (t) => {
  const calls = capiFetch(t);
  await send(makeEnv({ REPORT_ENABLED: "false" }), "203.0.113.24", "/.env");
  assert.equal(calls.length, 0);
});
