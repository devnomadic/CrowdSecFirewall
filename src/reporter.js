// Forwards the firewall's requests to the honeypot's CrowdSec engine, which detects attacks and
// reports them. Only the firewall Worker can call this one, through a service binding.

const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
const MAX_FIELD = 2000;

// Anything a visitor controls must not be able to end a quoted field or start a new log line.
const clean = (value) =>
  String(value || "-")
    .slice(0, MAX_FIELD)
    .replace(/["\\\x00-\x1f\x7f]/g, (c) => `%${c.charCodeAt(0).toString(16).padStart(2, "0")}`);

const pad = (n) => String(n).padStart(2, "0");

// One line in nginx's "combined" format, which the engine already knows how to read.
export function logLine({ ip, method, path, status, userAgent }, now = new Date()) {
  const time =
    `${pad(now.getUTCDate())}/${MONTHS[now.getUTCMonth()]}/${now.getUTCFullYear()}:` +
    `${pad(now.getUTCHours())}:${pad(now.getUTCMinutes())}:${pad(now.getUTCSeconds())} +0000`;
  return `${ip} - - [${time}] "${clean(method)} ${clean(path)} HTTP/1.1" ${Number(status)} 0 "-" "${clean(userAgent)}"`;
}

export default {
  async fetch(request, env) {
    const line = logLine(await request.json());
    if (env.FORWARD_ENABLED !== "true" || !env.HONEYPOT_URL || !env.INGEST_KEY) {
      console.log(`would forward ${line}`);
    } else {
      const res = await fetch(new URL("/ingest", env.HONEYPOT_URL), {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Ingest-Key": env.INGEST_KEY },
        body: JSON.stringify({ log: line }),
      });
      if (!res.ok) console.error(`honeypot rejected the request: HTTP ${res.status}`);
    }
    return new Response(null, { status: 204 });
  },
};
