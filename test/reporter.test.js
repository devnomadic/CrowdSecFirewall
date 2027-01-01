import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import reporter, { logLine } from "../src/reporter.js";
import firewall, { resetCache } from "../src/worker.js";

const entry = { ip: "203.0.113.9", method: "GET", path: "/.env", status: 404, userAgent: "curl/8" };
const on = { FORWARD_ENABLED: "true", HONEYPOT_URL: "https://decoy.example", INGEST_KEY: "k" };
const send = (env) => reporter.fetch(new Request("https://reporter/", { method: "POST", body: JSON.stringify(entry) }), env);

beforeEach(resetCache);

test("writes an nginx combined log line", () => {
  assert.equal(
    logLine(entry, new Date("2027-01-02T03:04:05Z")),
    '203.0.113.9 - - [02/Jan/2027:03:04:05 +0000] "GET /.env HTTP/1.1" 404 0 "-" "curl/8"',
  );
});

test("a visitor cannot forge extra fields or lines", () => {
  const line = logLine({ ...entry, userAgent: 'x" 200 0\n198.51.100.1 - - "\\' });
  assert.equal(line.split("\n").length, 1);
  assert.equal(line.split('"').length, 7);
  assert.ok(!line.includes("\\"));
});

test("posts the line to the honeypot with the key", async (t) => {
  const mock = t.mock.method(globalThis, "fetch", async () => new Response("ok"));
  await send(on);
  const [url, init] = mock.mock.calls[0].arguments;
  assert.equal(String(url), "https://decoy.example/ingest");
  assert.equal(init.headers["X-Ingest-Key"], "k");
  assert.match(JSON.parse(init.body).log, /^203\.0\.113\.9 - - .*"GET \/\.env HTTP\/1\.1" 404/);
});

test("only logs unless forwarding is fully set up", async (t) => {
  const mock = t.mock.method(globalThis, "fetch", async () => new Response("ok"));
  const log = t.mock.method(console, "log", () => {});
  for (const env of [{ ...on, FORWARD_ENABLED: "false" }, { ...on, INGEST_KEY: undefined }, { ...on, HONEYPOT_URL: "" }]) {
    await send(env);
  }
  assert.equal(mock.mock.callCount(), 0);
  assert.equal(log.mock.callCount(), 3);
});

test("firewall forwards served requests only, without query strings", async (t) => {
  t.mock.method(globalThis, "fetch", async () => new Response("x"));
  t.mock.method(console, "log", () => {});
  const sent = [];
  const waiting = [];
  const env = {
    ALLOWLIST: "198.51.100.0/24",
    BLOCKLIST: { async get(key) { return key === "list" ? "\n192.0.2.1\n" : null; } },
    REPORTER: { async fetch(url, init) { sent.push(JSON.parse(init.body)); } },
  };
  const ctx = { passThroughOnException() {}, waitUntil: (p) => waiting.push(p) };
  const visit = (ip) =>
    firewall.fetch(
      new Request("https://site.example/a?token=secret", { headers: { "CF-Connecting-IP": ip, "User-Agent": "ua" } }),
      env,
      ctx,
    );

  await visit("203.0.113.9");
  await visit("198.51.100.7"); // allowlisted
  await visit("192.0.2.1"); // blocked
  await Promise.all(waiting);
  assert.deepEqual(sent, [{ ip: "203.0.113.9", method: "GET", path: "/a", status: 200, userAgent: "ua" }]);
});
