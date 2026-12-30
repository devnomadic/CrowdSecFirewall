import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import worker, { isBlocked, sync, resetCache } from "../src/worker.js";

const DAY = 24 * 60 * 60 * 1000;

function makeEnv(extra = {}) {
  const store = new Map();
  return {
    store,
    BLOCKLIST_URL: "https://list.example/content",
    BLOCKLIST_USERNAME: "u",
    BLOCKLIST_PASSWORD: "p",
    ALLOWLIST: "",
    BLOCKLIST: {
      async get(key, opts) {
        const v = store.get(key) ?? null;
        const type = typeof opts === "string" ? opts : opts?.type;
        return v && type === "json" ? JSON.parse(v) : v;
      },
      async put(key, value) {
        store.set(key, value);
      },
    },
    ...extra,
  };
}

const serve = (t, body, status = 200) =>
  t.mock.method(globalThis, "fetch", async () => new Response(body, { status }));

beforeEach(resetCache);

test("blocks exact IPv4, IPv6 and CIDR entries only", async (t) => {
  const env = makeEnv();
  serve(t, "1.2.3.4\r\n2001:DB8::1\r\n10.0.0.0/8\r\n2001:db8:ffff::/48\r\n");
  assert.equal(await sync(env), "synced");
  for (const ip of ["1.2.3.4", "2001:db8:0:0:0:0:0:1", "10.9.8.7", "2001:db8:ffff::5"]) {
    assert.equal(await isBlocked(ip, env), true, ip);
  }
  for (const ip of ["1.2.3.40", "11.2.3.4", "11.0.0.1", "2001:db8::2"]) {
    assert.equal(await isBlocked(ip, env), false, ip);
  }
});

test("allowlist wins over the blocklist", async (t) => {
  const env = makeEnv({ ALLOWLIST: "1.2.3.0/24" });
  serve(t, "1.2.3.4\n");
  await sync(env);
  assert.equal(await isBlocked("1.2.3.4", env), false);
});

test("pulls at most once per 24 hours", async (t) => {
  const env = makeEnv();
  const mock = serve(t, "1.2.3.4\n");
  await sync(env, 0);
  assert.equal(await sync(env, DAY - 1), "fresh");
  assert.equal(mock.mock.callCount(), 1);
});

test("does not duplicate the list if the server ignores paging", async (t) => {
  const env = makeEnv();
  const body = Array.from({ length: 50001 }, (_, i) => `10.0.${i >> 8}.${i & 255}`).join("\n");
  const mock = serve(t, body);
  await sync(env);
  assert.equal(mock.mock.callCount(), 1);
});

test("keeps the old list on errors, empty and non-IP responses", async (t) => {
  const env = makeEnv();
  serve(t, "1.2.3.4\n");
  await sync(env, 0);
  const before = env.store.get("list");
  for (const [body, status] of [["", 200], ["<html>oops</html>", 200], ["slow down", 429]]) {
    t.mock.restoreAll();
    serve(t, body, status);
    await assert.rejects(sync(env, DAY));
  }
  assert.equal(env.store.get("list"), before);
});

test("fetch handler returns 403 when blocked and fails open on KV errors", async (t) => {
  const env = makeEnv();
  env.store.set("list", "\n1.2.3.4\n");
  serve(t, "origin");
  const ctx = { passThroughOnException() {} };
  const req = new Request("https://site.example/", { headers: { "CF-Connecting-IP": "1.2.3.4" } });
  assert.equal((await worker.fetch(req, env, ctx)).status, 403);

  resetCache();
  env.BLOCKLIST.get = async () => {
    throw new Error("KV down");
  };
  assert.equal(await (await worker.fetch(req, env, ctx)).text(), "origin");
});
