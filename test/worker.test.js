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

test("matches IPv6 entries however they are written", async (t) => {
  const env = makeEnv();
  serve(t, "2001:0db8:0000:0000:0000:0000:0000:0001\n2001:db8:0:0:0:0:0:2\n2001:db8::3\n2001:db8::0:4\n3:13:16::16:1:8:5\n");
  await sync(env);
  for (const ip of ["2001:db8::1", "2001:db8::2", "2001:db8::3", "2001:db8::4", "3:13:16:0:16:1:8:5"]) {
    assert.equal(await isBlocked(ip, env), true, ip);
  }
});

test("a bad entry is skipped without disabling or widening the block", async (t) => {
  const env = makeEnv({ ALLOWLIST: "nonsense/8" });
  serve(t, "1.2.3.4\n10.0.0.0/\n10.0.0.0/99\n192.0.2.0/24\n");
  t.mock.method(console, "error", () => {});
  await sync(env);
  assert.equal(await isBlocked("1.2.3.4", env), true);
  assert.equal(await isBlocked("192.0.2.9", env), true);
  assert.equal(await isBlocked("8.8.8.8", env), false);
});

test("says so when the list is cut off at the page limit", async (t) => {
  const env = makeEnv();
  let page = 0;
  t.mock.method(globalThis, "fetch", async () => {
    page++;
    return new Response(Array.from({ length: 50000 }, (_, i) => `10.${page}.${i >> 8}.${i & 255}`).join("\n"));
  });
  const error = t.mock.method(console, "error", () => {});
  await sync(env);
  assert.match(error.mock.calls[0].arguments[0], /truncated at 500000/);
});

test("checks the real IPv6 address behind Pseudo IPv4, and ignores the header otherwise", async (t) => {
  const env = makeEnv();
  env.store.set("list", "\n2001:db8::1\n1.2.3.4\n");
  serve(t, "origin");
  const ctx = { passThroughOnException() {} };
  const status = async (ip, ipv6) => {
    const headers = { "CF-Connecting-IP": ip, "CF-Connecting-IPv6": ipv6 };
    return (await worker.fetch(new Request("https://site.example/", { headers }), env, ctx)).status;
  };
  assert.equal(await status("240.1.2.3", "2001:db8::1"), 403);
  assert.equal(await status("1.2.3.4", "2001:db8::99"), 403);
});

test("logs a blocked request without its query string", async (t) => {
  const env = makeEnv();
  env.store.set("list", "\n1.2.3.4\n");
  const log = t.mock.method(console, "log", () => {});
  const req = new Request("https://site.example/a?token=secret", { headers: { "CF-Connecting-IP": "1.2.3.4" } });
  await worker.fetch(req, env, { passThroughOnException() {} });
  assert.equal(log.mock.calls[0].arguments[0], "blocked 1.2.3.4 GET site.example/a");
});
