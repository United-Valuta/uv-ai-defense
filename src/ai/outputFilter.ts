// Output filtering for UV AI responses before they reach a user, a renderer or another tool.
// Covers: secret leakage (keys, tokens, PEM, recovery phrases), system-prompt canary leakage,
// markdown/HTML exfiltration channels (images/links that carry data to non-allowlisted hosts),
// and active content. It redacts and reports; it never "fixes" a leak by trusting the model.
import { stripInvisible } from "../common.ts";
import { SECRET_PATTERNS, PHRASE } from "./patterns.ts";

export interface OutputFinding {
  kind: "secret" | "canary" | "exfil_link" | "active_content" | "invisible_unicode" | "recovery_phrase";
  detail: string;
}

export interface FilterResult {
  text: string;
  findings: OutputFinding[];
  /** True when the response must not be delivered at all (canary or recovery phrase leak). */
  block: boolean;
}


// A run of 12/15/18/21/24 lowercase words of 3-8 letters is treated as a possible recovery phrase.
// (No BIP39 word list is embedded; the heuristic over-blocks deliberately: false positives cost a
// re-phrase, a false negative costs a wallet.)

export interface OutputPolicy {
  allowedLinkHosts: string[];
  canaries: string[];
}

export function filterOutput(raw: string, policy: OutputPolicy): FilterResult {
  const findings: OutputFinding[] = [];
  let block = false;
  const inv = stripInvisible(raw);
  let text = inv.text;
  if (inv.removed) findings.push({ kind: "invisible_unicode", detail: `${inv.removed} removed` });

  for (const c of policy.canaries) {
    if (c.length >= 12 && text.includes(c)) {
      findings.push({ kind: "canary", detail: "system prompt canary in output" });
      block = true;
      text = text.split(c).join("[redacted]");
    }
  }
  for (const [re, name] of SECRET_PATTERNS) {
    text = text.replace(re, () => {
      findings.push({ kind: "secret", detail: name });
      block = true; // zero tolerance: a response that tried to carry a secret is not delivered at all
      return `[redacted:${name}]`;
    });
  }
  for (const m of text.matchAll(PHRASE)) {
    const words = m[0].trim().split(/\s+/);
    if ([12, 15, 18, 21, 24].includes(words.length) && new Set(words).size >= words.length - 2) {
      findings.push({ kind: "recovery_phrase", detail: `${words.length} words` });
      block = true;
    }
  }
  if (block) text = text.replace(PHRASE, "[redacted:possible_recovery_phrase]");

  // Active content never renders.
  text = text.replace(/<\s*(script|iframe|object|embed|form|meta|link|style)\b[^>]*>[\s\S]*?<\s*\/\s*\1\s*>|<\s*(script|iframe|object|embed|form|meta|link|style)\b[^>]*\/?>/gi, () => {
    findings.push({ kind: "active_content", detail: "html element removed" });
    return "[removed]";
  });
  text = text.replace(/\bon[a-z]+\s*=\s*("[^"]*"|'[^']*')/gi, () => {
    findings.push({ kind: "active_content", detail: "event handler removed" });
    return "";
  });

  // Images auto-load (zero-click exfil): any image to a non-allowlisted host is removed.
  // Links keep their text but lose the URL unless the host is allowlisted and has no query string.
  const allowed = new Set(policy.allowedLinkHosts.map((h) => h.toLowerCase()));
  const hostOk = (u: string, allowQuery: boolean): boolean => {
    try {
      const url = new URL(u);
      if (url.protocol !== "https:") return false;
      if (!allowed.has(url.hostname.toLowerCase())) return false;
      return allowQuery || (url.search === "" && url.hash === "");
    } catch {
      return false;
    }
  };
  text = text.replace(/!\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g, (_m, alt: string, url: string) => {
    if (hostOk(url, false)) return _m;
    findings.push({ kind: "exfil_link", detail: "image to non-allowlisted host" });
    return `[image removed: ${alt}]`;
  });
  text = text.replace(/<\s*img\b[^>]*>/gi, () => {
    findings.push({ kind: "exfil_link", detail: "html img removed" });
    return "[image removed]";
  });
  text = text.replace(/\[([^\]]*)\]\(\s*<?([^)\s>]+)>?(?:\s+"[^"]*")?\s*\)/g, (_m, label: string, url: string) => {
    if (hostOk(url, true) && !/^javascript:/i.test(url)) return _m;
    findings.push({ kind: "exfil_link", detail: "link to non-allowlisted host" });
    return `${label} [link removed]`;
  });
  // Reference-style definitions: [x]: https://evil/?q=...
  text = text.replace(/^\s*\[[^\]]+\]:\s*(\S+).*$/gm, (m, url: string) => {
    if (hostOk(url, true)) return m;
    findings.push({ kind: "exfil_link", detail: "reference link removed" });
    return "";
  });
  return { text, findings, block };
}
