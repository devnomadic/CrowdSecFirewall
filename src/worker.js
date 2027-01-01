// CrowdSec blocklist firewall for the Workers Free plan (10 ms CPU per invocation).
// The list is kept in KV as one newline-delimited string, so a lookup is a native
// substring search and the sync never has to parse it line by line.

const SYNC_INTERVAL_MS = 24 * 60 * 60 * 1000; // Community tier: one pull per 24 h
const PAGE_SIZE = 50000;
const MAX_PAGES = 10;
const CACHE_SECONDS = 300;

let cache; // { expires, data } shared by requests in the same isolate

export function normalizeIp(ip) {
  if (!ip.includes(":")) return ip;
  // The URL parser emits the canonical compressed, lowercase IPv6 form.
  return new URL(`http://[${ip}]/`).hostname.slice(1, -1);
}

function ipToBigInt(ip) {
  if (!ip.includes(":")) {
    return ip.split(".").reduce((n, o) => (n << 8n) | BigInt(o), 0n);
  }
  const [head, tail] = normalizeIp(ip).split("::");
  const groups = head ? head.split(":") : [];
  if (tail !== undefined) {
    const end = tail ? tail.split(":") : [];
    groups.push(...Array(8 - groups.length - end.length).fill("0"), ...end);
  }
  return groups.reduce((n, g) => (n << 16n) | BigInt(`0x${g}`), 0n);
}

function parseCidr(entry) {
  const [ip, len] = entry.trim().split("/");
  const v6 = ip.includes(":");
  const width = v6 ? 128 : 32;
  // Number("") is 0, so "10.0.0.0/" would otherwise match every address.
  const bits = len === undefined ? width : /^\d+$/.test(len) ? Number(len) : -1;
  if (bits < 0 || bits > width) throw new Error(`bad CIDR: ${entry}`);
  const shift = BigInt(width - bits);
  return { v6, shift, prefix: ipToBigInt(ip) >> shift };
}

// One bad entry is skipped, so it cannot switch off the rest.
function parseRanges(entries) {
  return entries.flatMap((entry) => {
    try {
      return [parseCidr(entry)];
    } catch (err) {
      console.error(`skipped entry: ${err.message}`);
      return [];
    }
  });
}

// Lookups compare text, so IPv6 entries must be written the same way as the visitor's address.
// Only entries with a leading zero or a run of zero groups are rewritten, to stay within CPU limits.
const IPV6_LINE = /^[0-9a-f]*:[0-9a-f:]*$/gm; // CIDR lines have a "/" and are compared as numbers
const LONG_FORM = /(?:^|:)(?:0[0-9a-f]|0:0(?::|$)|0::)|::0(?::|$)/;

function canonicalize(text) {
  if (!text.includes(":")) return text;
  return text.replace(IPV6_LINE, (line) => {
    const single = line.includes("::") && line.split(":").filter(Boolean).length === 7;
    if (!single && !LONG_FORM.test(line)) return line;
    try {
      return normalizeIp(line);
    } catch {
      return line;
    }
  });
}

function inRanges(ip, ranges) {
  if (ranges.length === 0) return false;
  const v6 = ip.includes(":");
  const n = ipToBigInt(ip);
  return ranges.some((r) => r.v6 === v6 && n >> r.shift === r.prefix);
}

// Returns only the lines containing "/", without splitting the whole list.
function cidrLines(list) {
  const found = [];
  for (let i = list.indexOf("/"); i !== -1; ) {
    const start = list.lastIndexOf("\n", i) + 1;
    const end = list.indexOf("\n", i);
    found.push(list.slice(start, end));
    i = list.indexOf("/", end);
  }
  return found;
}

function countLines(text) {
  let n = 0;
  for (let i = text.indexOf("\n"); i !== -1; i = text.indexOf("\n", i + 1)) n++;
  return n;
}

async function fetchList(env) {
  const headers = {
    Authorization: `Basic ${btoa(`${env.BLOCKLIST_USERNAME}:${env.BLOCKLIST_PASSWORD}`)}`,
  };
  let list = "\n";
  let count = 0;
  for (let page = 1; page <= MAX_PAGES; page++) {
    const url = new URL(env.BLOCKLIST_URL);
    url.searchParams.set("page", page);
    url.searchParams.set("page_size", PAGE_SIZE);
    const res = await fetch(url, { headers });
    if (!res.ok) throw new Error(`blocklist fetch failed: HTTP ${res.status}`);
    let text = (await res.text()).trim().toLowerCase();
    if (!text) break;
    if (text.includes("\r")) text = text.replaceAll("\r", "");
    // Guards against storing an HTML or JSON error page as the list.
    if (!/^[0-9a-f.:/]+(\n|$)/.test(text)) throw new Error("response is not an IP list");
    const lines = countLines(text) + 1;
    list += `${canonicalize(text)}\n`;
    count += lines;
    // A short page is the last one; an oversized one means paging was ignored.
    if (lines !== PAGE_SIZE) break;
    // A partial list still blocks more than an old one, but must not go unnoticed.
    if (page === MAX_PAGES) console.error(`blocklist truncated at ${count} entries; raise MAX_PAGES`);
  }
  return { list, count };
}

export async function sync(env, now = Date.now()) {
  const meta = await env.BLOCKLIST.get("meta", "json");
  if (meta && now - meta.updatedAt < SYNC_INTERVAL_MS) return "fresh";

  const { list, count } = await fetchList(env);
  // An empty answer is far more likely a misconfiguration than a clean internet.
  if (count === 0) throw new Error("blocklist is empty; keeping the previous one");

  await env.BLOCKLIST.put("list", list);
  await env.BLOCKLIST.put("meta", JSON.stringify({ updatedAt: now, count, cidrs: cidrLines(list) }));
  console.log(`synced ${count} entries`);
  return "synced";
}

async function load(env) {
  if (cache && cache.expires > Date.now()) return cache.data;
  const [list, meta] = await Promise.all([
    env.BLOCKLIST.get("list", { cacheTtl: CACHE_SECONDS }),
    env.BLOCKLIST.get("meta", { type: "json", cacheTtl: CACHE_SECONDS }),
  ]);
  const data = { list: list ?? "", ranges: parseRanges(meta?.cidrs ?? []) };
  cache = { expires: Date.now() + CACHE_SECONDS * 1000, data };
  return data;
}

function isAllowed(ip, env) {
  const allow = parseRanges((env.ALLOWLIST ?? "").split(",").filter((s) => s.trim()));
  return inRanges(ip, allow);
}

// With Cloudflare's Pseudo IPv4 set to overwrite headers, an IPv6 visitor shows up as a made-up
// address in 240.0.0.0/4. Only then is CF-Connecting-IPv6 read: otherwise a client could send it.
function clientIp(request) {
  const ip = request.headers.get("CF-Connecting-IP");
  const pseudo = ip && !ip.includes(":") && Number(ip.split(".")[0]) >= 240;
  return (pseudo && request.headers.get("CF-Connecting-IPv6")) || ip;
}

export async function isBlocked(rawIp, env) {
  const ip = normalizeIp(rawIp);
  if (isAllowed(ip, env)) return false;
  const { list, ranges } = await load(env);
  return list.includes(`\n${ip}\n`) || inRanges(ip, ranges);
}

export function resetCache() {
  cache = undefined;
}

// Hands each request to the reporting Worker after the visitor has the response.
// Query strings stay here: they can hold tokens and personal data.
function forward(request, status, env, ctx) {
  try {
    const ip = clientIp(request);
    if (!env.REPORTER || !ip || isAllowed(normalizeIp(ip), env)) return;
    const body = JSON.stringify({
      ip,
      method: request.method,
      path: new URL(request.url).pathname,
      status,
      userAgent: request.headers.get("User-Agent"),
    });
    ctx.waitUntil(
      env.REPORTER.fetch("https://reporter/", { method: "POST", body }).catch((err) =>
        console.error(`reporter failed: ${err.message}`),
      ),
    );
  } catch (err) {
    console.error(`reporter failed: ${err.message}`);
  }
}

export default {
  async fetch(request, env, ctx) {
    ctx.passThroughOnException();
    try {
      const ip = clientIp(request);
      if (ip && (await isBlocked(ip, env))) {
        // Path only: query strings can hold tokens and personal data.
        const { host, pathname } = new URL(request.url);
        console.log(`blocked ${ip} ${request.method} ${host}${pathname}`);
        // Not forwarded: its 403s would get an address reported just for being on the list.
        return new Response("Access denied\n", {
          status: 403,
          headers: { "Cache-Control": "no-store" },
        });
      }
    } catch (err) {
      // Fail open: a broken firewall must not take the site down.
      console.error(`lookup failed: ${err.message}`);
    }
    const response = await fetch(request);
    forward(request, response.status, env, ctx);
    return response;
  },

  async scheduled(controller, env) {
    await sync(env);
  },
};
