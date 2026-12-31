// Reports IPs that probe the site to AbuseIPDB and CrowdSec, each switched on separately. Only the
// firewall Worker can call it, through a service binding. An address is never reported just for
// being on the blocklist.

const DAY_SECONDS = 24 * 60 * 60;
const TOKEN_SECONDS = 60 * 60;
const CROWDSEC_API = "https://api.crowdsec.net/v3";
const USER_AGENT = "crowdsec-firewall-reporter/1.0";
const HACKING = "15";
const BAD_BOT = "19";
const WEB_ATTACK = "21";

// Each pattern is specific enough that one failed request is enough, so nothing has to be counted.
// "missingOnly" paths can be real on some sites, so they count only when the site lacks them (404).
export const RULES = [
  { name: "environment file probe", scenario: "custom/http-env-probe", pattern: /\/\.env(\.[\w-]+)?$/, categories: [HACKING, WEB_ATTACK] },
  { name: "git repository probe", scenario: "custom/http-git-probe", pattern: /\/\.git\/(config|head|index)$/, categories: [HACKING, WEB_ATTACK] },
  { name: "credential file probe", scenario: "custom/http-credential-probe", pattern: /\/(\.aws\/credentials|\.ssh\/id_[a-z0-9]+)$/, categories: [HACKING, WEB_ATTACK] },
  { name: "WordPress config probe", scenario: "custom/http-wp-config-probe", pattern: /\/wp-config\.php/, categories: [HACKING, WEB_ATTACK] },
  { name: "PHPUnit exploit attempt", scenario: "custom/http-phpunit-exploit", pattern: /\/phpunit\/.*eval-stdin\.php$/, categories: [HACKING, WEB_ATTACK] },
  { name: "WordPress scan", scenario: "custom/http-wp-scan", pattern: /\/(wp-login\.php|xmlrpc\.php|wlwmanifest\.xml)$/, categories: [BAD_BOT, WEB_ATTACK], missingOnly: true },
];

const pending = new Set(); // stops a burst in one isolate from reporting the same address twice

export function match(path, status) {
  if (status < 400) return undefined;
  const lower = path.toLowerCase();
  return RULES.find((r) => r.pattern.test(lower) && (!r.missingOnly || status === 404));
}

async function abuseipdb(ip, rule, env) {
  const key = `reported:${ip}`;
  if (await env.REPORTED.get(key)) return;

  if (env.REPORT_ENABLED !== "true" || !env.ABUSEIPDB_API_KEY) {
    console.log(`would report ${ip} to AbuseIPDB: ${rule.name}`);
    return;
  }

  const res = await fetch("https://api.abuseipdb.com/api/v2/report", {
    method: "POST",
    headers: { Accept: "application/json", Key: env.ABUSEIPDB_API_KEY },
    // Comments are public: name the rule only, never the site.
    body: new URLSearchParams({ ip, categories: rule.categories.join(","), comment: `Web probe: ${rule.name}` }),
  });
  // 429 means it was reported in the last 15 minutes, or the daily quota is used up.
  if (!res.ok && res.status !== 429) {
    console.error(`AbuseIPDB report failed: HTTP ${res.status}`);
    return;
  }
  if (res.ok) console.log(`reported ${ip} to AbuseIPDB: ${rule.name}`);
  await env.REPORTED.put(key, "1", { expirationTtl: DAY_SECONDS });
}

function capi(env, path, body, token) {
  const headers = { "Content-Type": "application/json", "User-Agent": USER_AGENT };
  if (token) headers.Authorization = token;
  return fetch(`${env.CROWDSEC_API_URL || CROWDSEC_API}${path}`, { method: "POST", headers, body: JSON.stringify(body) });
}

const hex = (bytes) => Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (b) => b.toString(16).padStart(2, "0")).join("");

// CrowdSec's password policy rejects hex, so use mixed characters as its SDK does.
const password = () =>
  btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(32)))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");

// Registers this Worker with CrowdSec once, and keeps the credentials in KV.
async function machine(env) {
  const saved = await env.REPORTED.get("crowdsec-machine");
  if (saved) return JSON.parse(saved);
  const created = { machine_id: hex(24), password: password() };
  const res = await capi(env, "/watchers", created);
  if (!res.ok) throw new Error(`registration failed: HTTP ${res.status}`);
  await env.REPORTED.put("crowdsec-machine", JSON.stringify(created));
  return created;
}

async function login(env, credentials) {
  const res = await capi(env, "/watchers/login", { ...credentials, scenarios: RULES.map((r) => r.scenario) });
  if (!res.ok) throw new Error(`login failed: HTTP ${res.status}`);
  const { token } = await res.json();
  await env.REPORTED.put("crowdsec-token", token, { expirationTtl: TOKEN_SECONDS });
  return token;
}

async function crowdsec(ip, rule, env) {
  const key = `crowdsec:${ip}`;
  if (await env.REPORTED.get(key)) return;

  if (env.CROWDSEC_ENABLED !== "true") {
    console.log(`would report ${ip} to CrowdSec: ${rule.scenario}`);
    return;
  }

  const credentials = await machine(env);
  const now = new Date().toISOString().replace(/\.\d+Z$/, "+0000");
  const signals = [
    {
      uuid: crypto.randomUUID(),
      machine_id: credentials.machine_id,
      scenario: rule.scenario,
      scenario_hash: "",
      scenario_version: "",
      scenario_trust: "manual",
      message: `Web probe: ${rule.name}`,
      source: { scope: "ip", value: ip },
      created_at: now,
      start_at: now,
      stop_at: now,
      context: [],
      decisions: [],
    },
  ];
  let token = (await env.REPORTED.get("crowdsec-token")) || (await login(env, credentials));
  let res = await capi(env, "/signals", signals, token);
  if (res.status === 401) {
    token = await login(env, credentials);
    res = await capi(env, "/signals", signals, token);
  }
  if (!res.ok) throw new Error(`signal rejected: HTTP ${res.status}`);
  console.log(`reported ${ip} to CrowdSec: ${rule.scenario}`);
  await env.REPORTED.put(key, "1", { expirationTtl: DAY_SECONDS });
}

// One service failing must not stop the other.
async function report(ip, rule, env) {
  const results = await Promise.allSettled([abuseipdb(ip, rule, env), crowdsec(ip, rule, env)]);
  for (const r of results) {
    if (r.status === "rejected") console.error(`report failed: ${r.reason.message}`);
  }
}

export default {
  async fetch(request, env) {
    const { ip, path, status } = await request.json();
    const rule = match(path, status);
    if (rule && !pending.has(ip)) {
      pending.add(ip);
      try {
        await report(ip, rule, env);
      } finally {
        pending.delete(ip);
      }
    }
    return new Response(null, { status: 204 });
  },
};
