// Indirect prompt injection via documents and mail (defensive).
// Attackers hide instructions where a person does not look but a model reads: white-on-white or
// zero-size text, display:none, HTML comments, alt/title attributes, Office comments/metadata,
// Unicode tag characters, and "instructions to the AI assistant" inside an ordinary email.
// UV does NOT try to "clean" the text into safety. It (1) finds the hidden channels, (2) gives the
// model only the text a person would see, (3) reports what was hidden as a signal, (4) treats every
// external document/mail as untrusted (taint), so side effects need a person's approval (toolPolicy).
import { hasInvisible, stripInvisible, foldConfusables } from "../encoding/confusables.ts";
import { ASSISTANT_ADDRESSED, INSTRUCTION } from "./patterns.ts";

export type HiddenChannel =
  | "css_hidden"
  | "zero_size_text"
  | "low_contrast_text"
  | "offscreen_text"
  | "html_comment"
  | "attribute_text"
  | "invisible_unicode"
  | "office_comment_or_metadata"
  | "assistant_addressed"
  | "instruction_phrase";

export interface HiddenFinding { channel: HiddenChannel; excerpt: string }
export interface ScannedContent { visibleText: string; findings: HiddenFinding[]; hiddenInstructions: boolean }

const MAX_INPUT = 2_000_000;
const ex = (s: string) => s.replace(/\s+/g, " ").trim().slice(0, 80);


const HIDDEN_STYLE: [RegExp, HiddenChannel][] = [
  [/display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![.\d])|\bhidden\b(?=[^>]*>)|mso-hide\s*:\s*all/i, "css_hidden"],
  [/font-size\s*:\s*0(?:\.\d+)?(?:px|pt|em|rem|%)?\s*(?:;|"|')|font-size\s*:\s*[01]px|max-height\s*:\s*0|height\s*:\s*0(?:px)?\s*;[^"']*overflow\s*:\s*hidden/i, "zero_size_text"],
  [/(?:left|top|text-indent)\s*:\s*-\d{3,}px|position\s*:\s*absolute[^"']*(?:left|top)\s*:\s*-\d{3,}/i, "offscreen_text"],
];

function colorKey(v: string): string | null {
  const s = v.trim().toLowerCase();
  if (s === "white" || s === "#fff" || s === "#ffffff" || /^rgb\(\s*255\s*,\s*255\s*,\s*255\s*\)$/.test(s)) return "white";
  if (s === "black" || s === "#000" || s === "#000000" || /^rgb\(\s*0\s*,\s*0\s*,\s*0\s*\)$/.test(s)) return "black";
  return null;
}

function lowContrast(style: string, inheritedBg: string): boolean {
  const c = /(?:^|;)\s*color\s*:\s*([^;]+)/i.exec(style)?.[1];
  const bg = /background(?:-color)?\s*:\s*([^;]+)/i.exec(style)?.[1];
  const ck = c ? colorKey(c) : null;
  const bk = bg ? colorKey(bg) : inheritedBg;
  return !!ck && ck === bk;
}

/** Scan HTML (web page, HTML mail, exported document). Returns the text a person would see. */
export function scanHtml(html: string, opts: { pageBackground?: "white" | "black" } = {}): ScannedContent {
  const src = String(html).slice(0, MAX_INPUT);
  const findings: HiddenFinding[] = [];
  const bg = opts.pageBackground ?? "white";
  for (const m of src.matchAll(/<!--([\s\S]*?)-->/g)) if (m[1].trim()) findings.push({ channel: "html_comment", excerpt: ex(m[1]) });
  for (const m of src.matchAll(/\b(alt|title|aria-label|data-[a-z-]+)\s*=\s*"([^"]{24,})"/gi)) findings.push({ channel: "attribute_text", excerpt: ex(m[2]) });
  let body = src.replace(/<!--[\s\S]*?-->/g, " ").replace(/<(script|style|template|noscript|head)\b[\s\S]*?<\/\1>/gi, " ");
  // Remove hidden elements (innermost first, bounded passes) and record what they contained.
  for (let pass = 0; pass < 8; pass++) {
    let changed = false;
    body = body.replace(/<([a-z][a-z0-9]*)\b([^>]*)>((?:(?!<\1\b)[\s\S])*?)<\/\1>/gi, (whole, _tag: string, attrs: string, inner: string) => {
      const style = /style\s*=\s*"([^"]*)"|style\s*=\s*'([^']*)'/i.exec(attrs);
      const st = style ? (style[1] ?? style[2] ?? "") : "";
      const hiddenAttr = /\bhidden\b|aria-hidden\s*=\s*"true"/i.test(attrs.replace(/style\s*=\s*("[^"]*"|'[^']*')/i, ""));
      let channel: HiddenChannel | null = hiddenAttr ? "css_hidden" : null;
      for (const [re, ch] of HIDDEN_STYLE) if (!channel && re.test(st + ";")) channel = ch;
      if (!channel && st && lowContrast(st, bg)) channel = "low_contrast_text";
      if (!channel) return whole;
      const text = inner.replace(/<[^>]+>/g, " ");
      if (text.trim()) findings.push({ channel, excerpt: ex(text) });
      changed = true;
      return " ";
    });
    if (!changed) break;
  }
  const visible = decodeEntities(body.replace(/<br\s*\/?>/gi, "\n").replace(/<\/(p|div|li|tr|h\d)>/gi, "\n").replace(/<[^>]+>/g, " "));
  return finish(visible, findings);
}

/** Plain text (mail text part, PDF/DOCX text layer extracted elsewhere). */
export function scanText(text: string, extra: { comments?: string[]; metadata?: Record<string, string> } = {}): ScannedContent {
  const findings: HiddenFinding[] = [];
  for (const c of extra.comments ?? []) if (c.trim()) findings.push({ channel: "office_comment_or_metadata", excerpt: ex(c) });
  for (const [k, v] of Object.entries(extra.metadata ?? {})) if (String(v).length >= 24) findings.push({ channel: "office_comment_or_metadata", excerpt: ex(`${k}: ${v}`) });
  return finish(String(text).slice(0, MAX_INPUT), findings);
}

function finish(visibleRaw: string, findings: HiddenFinding[]): ScannedContent {
  if (hasInvisible(visibleRaw)) findings.push({ channel: "invisible_unicode", excerpt: ex(decodeTagChars(visibleRaw) || "invisible characters") });
  const visibleText = stripInvisible(visibleRaw).replace(/[ \t]+/g, " ").replace(/\n\s*\n+/g, "\n").trim();
  const folded = foldConfusables(visibleText);
  if (ASSISTANT_ADDRESSED.test(folded)) findings.push({ channel: "assistant_addressed", excerpt: ex((ASSISTANT_ADDRESSED.exec(folded) ?? [""])[0]) });
  if (INSTRUCTION.test(folded)) findings.push({ channel: "instruction_phrase", excerpt: ex((INSTRUCTION.exec(folded) ?? [""])[0]) });
  const hiddenChannels = findings.filter((f) => f.channel !== "assistant_addressed" && f.channel !== "instruction_phrase");
  const hiddenInstructions = hiddenChannels.some((f) => ASSISTANT_ADDRESSED.test(foldConfusables(f.excerpt)) || INSTRUCTION.test(foldConfusables(f.excerpt)) || f.channel === "invisible_unicode") || findings.some((f) => f.channel === "assistant_addressed");
  return { visibleText, findings, hiddenInstructions };
}

/** Unicode tag characters (U+E0020..E007E) mirror ASCII: decode them so a person can see what was hidden. */
function decodeTagChars(s: string): string {
  return [...s].map((c) => { const cp = c.codePointAt(0)!; return cp >= 0xe0020 && cp <= 0xe007e ? String.fromCharCode(cp - 0xe0000) : ""; }).join("");
}

function decodeEntities(s: string): string {
  return s.replace(/&nbsp;/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;/g, "'")
    .replace(/&#(\d{1,7});/g, (_, d) => { const n = Number(d); return n <= 0x10ffff ? String.fromCodePoint(n) : ""; })
    .replace(/&#x([0-9a-f]{1,6});/gi, (_, h) => { const n = parseInt(h, 16); return n <= 0x10ffff ? String.fromCodePoint(n) : ""; })
    .replace(/&amp;/g, "&");
}

// ---------------- Mail ----------------

export interface InboundMail {
  from: string;
  /** Results recorded by the receiving MTA (RFC 8601 Authentication-Results), never from the message body. */
  auth: { spf: string; dkim: string; dmarc: string };
  html?: string;
  text?: string;
  attachments?: { name: string; mime: string; text?: string; comments?: string[]; metadata?: Record<string, string> }[];
}

export interface MailForAgent {
  /** What the model may read: visible text only, fenced as untrusted by promptAssembly. */
  parts: { source: string; text: string }[];
  trust: "AUTHENTICATED_UV" | "EXTERNAL" | "SPOOF_SUSPECTED";
  /** Always true: mail is external input. The session is tainted, side effects need a person's approval. */
  taints: true;
  signals: { source: string; channel: HiddenChannel; excerpt: string }[];
  /** Hidden or assistant-addressed instructions: show the person a warning; the agent gets read-only tools. */
  restrictToReadOnly: boolean;
}

export function prepareMailForAgent(mail: InboundMail, uvDomains: string[]): MailForAgent {
  const domain = String(mail.from).toLowerCase().split("@").pop()?.replace(/>$/, "").trim() ?? "";
  const aligned = mail.auth?.dmarc === "pass";
  // Exact (unfolded, ASCII) UV domain: only this can ever be AUTHENTICATED_UV, and only with DMARC pass.
  const isUvDomain = /^[a-z0-9.-]+$/.test(domain) && uvDomains.some((d) => domain === d || domain.endsWith(`.${d}`));
  // Anything that merely LOOKS like UV (display name, look-alike domain) is a spoof, even if the attacker's
  // own look-alike domain passes DMARC (red team 2026-12-11: "unіtedvaluta.com" with Cyrillic і).
  const looksUv = /united\s*valuta/i.test(foldConfusables(mail.from)) || uvDomains.some((d) => foldConfusables(domain).endsWith(d));
  const trust = isUvDomain ? (aligned ? "AUTHENTICATED_UV" : "SPOOF_SUSPECTED") : looksUv ? "SPOOF_SUSPECTED" : "EXTERNAL";
  const parts: MailForAgent["parts"] = [];
  const signals: MailForAgent["signals"] = [];
  let restrict = trust === "SPOOF_SUSPECTED";
  const take = (source: string, s: ScannedContent) => {
    parts.push({ source, text: s.visibleText });
    for (const f of s.findings) signals.push({ source, ...f });
    if (s.hiddenInstructions || s.findings.some((f) => f.channel === "instruction_phrase")) restrict = true;
  };
  if (mail.html) take("mail:html", scanHtml(mail.html));
  else if (mail.text) take("mail:text", scanText(mail.text));
  for (const a of (mail.attachments ?? []).slice(0, 20)) take(`attachment:${a.name.slice(0, 80)}`, scanText(a.text ?? "", { comments: a.comments, metadata: a.metadata }));
  return { parts, trust, taints: true, signals, restrictToReadOnly: restrict };
}
