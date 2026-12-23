// Capped outbound links: limits how much data a session that has read untrusted content can carry out in URLs.
// An injected prompt that cannot be recognised can still be limited in what it does: every URL the assistant fetches or
// renders is measured by how much it CAN carry, whatever the encoding, instead of by what it looks like.
// This is damage limitation, not a boundary: a small amount can still leave. A URL built from untrusted data should also
// be a CONTROL argument that needs the user's confirmation (ruleOfTwo.checkPlannedCall).

export type OutboundDecision = { decision: "ALLOW" | "DENY"; reasons: string[] };
/** Server-held, one per session. With several server instances the caller must keep it in shared storage. */
export interface OutboundBudget { used: number; limit: number }
export const outboundBudget = (limit: number): OutboundBudget => ({ used: 0, limit });

/**
 * How much a URL can carry out, whatever the encoding: letters and digits; every non-ASCII character (invisible ones
 * included) counted double; punctuation that follows punctuation; and userinfo plus all host labels before the last two
 * (a DNS lookup alone leaks those). The port and
 * IP-literal hosts count in full, and the host is also read the way a URL parser reads it (other dot characters).
 * Residual (stated): the registered domain itself, letter case in it, and the choice of single separators.
 * This is a cap PER URL; pass an OutboundBudget to checkOutboundCapacity for a cap per session.
 */
export function urlCapacity(value: string): number {
  const s = String(value);
  const m = /^(?:[a-z][a-z0-9+.-]*:)?[\\/]{2}([^\\/?#]*)/i.exec(s); // "//host" too: a browser fills in the scheme
  let rest = m ? s.slice(m[0].length) : s;
  try { rest = decodeURIComponent(rest); } catch { /* keep raw */ }
  const authority = m ? m[1] : "";
  const at = authority.lastIndexOf("@");
  const port = /:([^:\]]*)$/.exec(authority.slice(at + 1));
  const rawHost = port ? authority.slice(at + 1, at + 1 + port.index) : authority.slice(at + 1);
  const parsedHost = parsedHostname(s);
  return carried(rest) + Math.max(hostCapacity(rawHost), hostCapacity(parsedHost)) + carried(port?.[1] ?? "") + carried(authority.slice(0, Math.max(at, 0)));
}
/** The host as a browser on some page would see it ("" when the value names no host of its own). */
function parsedHostname(s: string): string {
  try { const h = new URL(s, "https://base.invalid").hostname; return h === "base.invalid" ? "" : h; } catch { return ""; }
}
/** IPv6 literal, dotted IPv4, or the decimal / hex / octal forms browsers turn into an IPv4 address. */
export function isIpHost(host: string): boolean {
  const last = host.split(".").filter(Boolean).at(-1) ?? "";
  return host.startsWith("[") || /^(?:0x[0-9a-f]*|\d+)$/i.test(last);
}
function hostCapacity(host: string): number {
  if (isIpHost(host)) return carried(host);
  const extra = host.split(".").filter(Boolean).slice(0, -2);
  return carried((extra[0]?.toLowerCase() === "www" ? extra.slice(1) : extra).join("")); // one leading www is free
}
function carried(s: string): number {
  let n = 0, prevPunct = false;
  for (const ch of s) {
    const cp = ch.codePointAt(0)!;
    if (/[A-Za-z0-9]/.test(ch)) { n++; prevPunct = false; }
    else if (cp > 0x7e || cp < 0x20) { n += 2; prevPunct = false; }
    else { if (prevPunct) n++; prevPunct = true; }
  }
  return n;
}
/**
 * Check a URL before it leaves the session. The limits are the caller's choice: measure ordinary links first. Without
 * `budget` the cap is per URL only, so data split over many URLs is not stopped. Every allowed URL costs at least 2:
 * which URL is chosen also carries information.
 */
export function checkOutboundCapacity(value: string, sessionTainted: boolean, limits: { perUrl: number }, budget?: OutboundBudget): OutboundDecision {
  if (!sessionTainted) return { decision: "ALLOW", reasons: [] };
  const raw = /^(?:[a-z][a-z0-9+.-]*:)?[\\/]{2}(?:[^\\/?#]*@)?(\[[^\]]*\]?|[^\\/?#:]*)/i.exec(String(value))?.[1] ?? "";
  if (isIpHost(raw) || isIpHost(parsedHostname(String(value)))) return { decision: "DENY", reasons: ["ip_host_from_tainted_session"] };
  const capacity = urlCapacity(value);
  if (!(capacity <= limits.perUrl)) return { decision: "DENY", reasons: ["outbound_capacity_exceeded"] };
  if (budget) {
    const cost = Math.max(2, capacity);
    if (!(budget.used + cost <= budget.limit)) return { decision: "DENY", reasons: ["session_outbound_budget_exceeded"] };
    budget.used += cost;
  }
  return { decision: "ALLOW", reasons: [] };
}
