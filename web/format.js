// Formatting helpers shared by the UI and charts.

const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };
export const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ESC[c]);

const nf = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

// 1,284 in full under 10,000, compact above (12.9K).
export const fmtNum = (n) => (Math.abs(n) < 10000 ? nf.format(n || 0) : compact.format(n));

export function fmtBytes(b) {
  if (!b) return "0 B";
  const u = ["B", "kB", "MB", "GB", "TB"];
  let i = 0;
  while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
  return `${b >= 100 || i === 0 ? Math.round(b) : b.toFixed(1)} ${u[i]}`;
}

export const fmtRate = (bps) => `${fmtBytes(bps)}/s`;

export function fmtDur(ms) {
  if (!(ms > 0)) return "0s";
  const s = Math.floor(ms / 1000);
  if (s < 1) return `${ms}ms`;
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, "0")}s`;
  const h = Math.floor(m / 60);
  return `${h}h ${String(m % 60).padStart(2, "0")}m`;
}

const tf = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
const tfShort = new Intl.DateTimeFormat(undefined, { hour: "2-digit", minute: "2-digit", hour12: false });
export const fmtTime = (t) => tf.format(new Date(t));
export const fmtClock = (t) => tfShort.format(new Date(t));

export function relTime(t) {
  if (!t) return "never";
  const s = Math.round((Date.now() - new Date(t).getTime()) / 1000);
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return `${Math.floor(s / 86400)}d ago`;
}

// Approximate registrable domain (the server uses the full public suffix list).
const SLD = new Set(["co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "gouv"]);
export function registrable(host) {
  if (!host || /^[\d.]+$/.test(host) || host.includes(":")) return "";
  const p = host.split(".");
  if (p.length <= 2) return host;
  const n = SLD.has(p[p.length - 2]) && p[p.length - 1].length === 2 ? 3 : 2;
  return p.slice(-n).join(".");
}
