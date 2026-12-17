// GOOD BOTS ARE WELCOME (project decision 2026-12-11).
// AI-defense and Defender must never block good bots or AI crawlers BY DEFAULT: search engines and AI
// search/assistant crawlers stay allowed for SEO, on UV sites and on every customer site built with UV AI,
// Domains and Deploy. This module turns that into one decision function:
//
//   verified good bot, public read      -> ALLOW_CRAWLER: own crawler budget, never a challenge/CAPTCHA,
//                                          never the anti-abuse limiter that humans/AI-agents share.
//   verified AI-training crawler        -> ROBOTS_POLICY: the site's robots.txt decides; defense never
//                                          hard-blocks it by default (UV's own site opts out of training there).
//   claims to be a bot, NOT verified    -> TREAT_AS_VISITOR: normal limits like any visitor. Not blocked.
//   any bot/agent wanting to DO something (non-GET, account, money, keys, admin)
//                                       -> AGENT_IDENTITY_REQUIRED: a crawler user-agent confers nothing;
//                                          actions need UV agent identity (agentIdentity.ts / uvAuthProfile.ts).
//
// Verification methods are the vendors' own (checked 2026-12-11): forward-confirmed reverse DNS for Google and
// Apple; published IP-range JSON for Google, Bing, OpenAI, Perplexity; Web Bot Auth (RFC 9421) signatures where
// the agent signs. Anthropic publishes no IP list ("blocking IP addresses ... may not work"), so its crawlers are
// never verifiable by IP: they are not blocked, they follow robots.txt and visitor limits.

export type CrawlerPurpose = "SEARCH" | "AI_SEARCH" | "AI_ASSISTANT" | "AI_TRAINING";

export interface CrawlerEntry {
  id: string;
  ua: RegExp;
  purpose: CrawlerPurpose;
  /** Forward-confirmed reverse-DNS suffixes (PTR must end with one AND resolve back to the same IP). */
  rdnsSuffixes?: string[];
  /** Vendor-published IP-range JSON (the caller keeps a cached copy and answers inPublishedRanges). */
  ipRangesUrls?: string[];
  /** signature-agent value for Web Bot Auth (RFC 9421) verification at the edge. */
  webBotAuthAgent?: string;
  source: string;
}

export const GOOD_CRAWLERS: readonly CrawlerEntry[] = [
  { id: "googlebot", ua: /\bGooglebot\b|\bGoogle-InspectionTool\b|\bGoogleOther\b/i, purpose: "SEARCH", rdnsSuffixes: ["googlebot.com", "google.com", "googleusercontent.com"], ipRangesUrls: ["https://developers.google.com/static/search/apis/ipranges/googlebot.json"], source: "https://developers.google.com/search/docs/crawling-indexing/verifying-googlebot" },
  { id: "bingbot", ua: /\bbingbot\b|\bmsnbot\b/i, purpose: "SEARCH", ipRangesUrls: ["https://www.bing.com/toolbox/bingbot.json"], source: "https://www.bing.com/webmasters/help/how-to-verify-bingbot-3905dc26" },
  { id: "applebot", ua: /\bApplebot\b(?!-Extended)/i, purpose: "SEARCH", rdnsSuffixes: ["applebot.apple.com"], source: "https://support.apple.com/en-us/119829" },
  { id: "duckduckbot", ua: /\bDuckDuckBot\b/i, purpose: "SEARCH", source: "https://duckduckgo.com/duckduckgo-help-pages/results/duckduckbot" },
  { id: "oai-searchbot", ua: /\bOAI-SearchBot\b/i, purpose: "AI_SEARCH", ipRangesUrls: ["https://openai.com/searchbot.json"], source: "https://platform.openai.com/docs/bots" },
  { id: "chatgpt-user", ua: /\bChatGPT-User\b/i, purpose: "AI_ASSISTANT", ipRangesUrls: ["https://openai.com/chatgpt-user.json"], webBotAuthAgent: "https://chatgpt.com", source: "https://platform.openai.com/docs/bots" },
  { id: "perplexitybot", ua: /\bPerplexityBot\b/i, purpose: "AI_SEARCH", ipRangesUrls: ["https://www.perplexity.ai/perplexitybot.json"], source: "https://docs.perplexity.ai/guides/bots" },
  { id: "perplexity-user", ua: /\bPerplexity-User\b/i, purpose: "AI_ASSISTANT", ipRangesUrls: ["https://www.perplexity.ai/perplexity-user.json"], source: "https://docs.perplexity.ai/guides/bots" },
  { id: "claude-searchbot", ua: /\bClaude-SearchBot\b/i, purpose: "AI_SEARCH", source: "https://support.anthropic.com/en/articles/8896518" },
  { id: "claude-user", ua: /\bClaude-User\b/i, purpose: "AI_ASSISTANT", source: "https://support.anthropic.com/en/articles/8896518" },
  // Training crawlers: robots.txt decides (never a default block by defense).
  { id: "gptbot", ua: /\bGPTBot\b/i, purpose: "AI_TRAINING", ipRangesUrls: ["https://openai.com/gptbot.json"], source: "https://platform.openai.com/docs/bots" },
  { id: "claudebot", ua: /\bClaudeBot\b|\banthropic-ai\b/i, purpose: "AI_TRAINING", source: "https://support.anthropic.com/en/articles/8896518" },
  { id: "ccbot", ua: /\bCCBot\b/i, purpose: "AI_TRAINING", source: "https://commoncrawl.org/ccbot" },
];

export interface CrawlerEvidence {
  userAgent?: string;
  ip: string;
  /** PTR lookup + forward lookup done at the edge (never from request headers). */
  rdns?: { ptr: string; forwardIps: string[] } | null;
  /** Membership of ip in a vendor's published ranges (cached copy at the edge). */
  inPublishedRanges?: (url: string, ip: string) => boolean;
  /** Result of Web Bot Auth / RFC 9421 verification at the edge (edge/web-bot-auth.ts). */
  webBotAuth?: { verified: boolean; signatureAgent?: string } | null;
}

export interface CrawlerIdentity { crawler: CrawlerEntry | null; verified: boolean; method: "RDNS" | "IP_RANGES" | "WEB_BOT_AUTH" | "NONE" }

export function identifyCrawler(e: CrawlerEvidence): CrawlerIdentity {
  const ua = String(e?.userAgent ?? "").slice(0, 512);
  const crawler = GOOD_CRAWLERS.find((c) => c.ua.test(ua)) ?? null;
  if (!crawler) return { crawler: null, verified: false, method: "NONE" };
  if (crawler.webBotAuthAgent && e.webBotAuth?.verified && e.webBotAuth.signatureAgent === crawler.webBotAuthAgent) return { crawler, verified: true, method: "WEB_BOT_AUTH" };
  const ptr = String(e.rdns?.ptr ?? "").toLowerCase().replace(/\.$/, "");
  if (crawler.rdnsSuffixes && ptr && e.rdns!.forwardIps.includes(e.ip) && crawler.rdnsSuffixes.some((s) => ptr === s || ptr.endsWith(`.${s}`))) return { crawler, verified: true, method: "RDNS" };
  if (crawler.ipRangesUrls && e.inPublishedRanges && crawler.ipRangesUrls.some((u) => e.inPublishedRanges!(u, e.ip))) return { crawler, verified: true, method: "IP_RANGES" };
  return { crawler, verified: false, method: "NONE" };
}

export type CrawlerDecision =
  | { action: "ALLOW_CRAWLER"; budget: "CRAWLER"; challenge: false; crawler: string }
  | { action: "ROBOTS_POLICY"; budget: "CRAWLER"; challenge: false; crawler: string }
  | { action: "TREAT_AS_VISITOR"; budget: "VISITOR"; challenge: false; reason: string }
  | { action: "AGENT_IDENTITY_REQUIRED"; reason: string }
  | { action: "NOT_A_CRAWLER" };

const ACTION_PATH = /^\/(api|account|auth|login|signin|wallet|pay|billing|checkout|admin|settings|oauth|machine|approvals?)(\/|$)/i;

export function crawlerDecision(e: CrawlerEvidence, req: { method: string; path: string }): CrawlerDecision {
  const id = identifyCrawler(e);
  if (!id.crawler) return { action: "NOT_A_CRAWLER" };
  const read = req.method === "GET" || req.method === "HEAD";
  // Reading public pages is what crawlers do. Doing things is not: that needs agent identity, for everyone.
  if (!read || ACTION_PATH.test(req.path)) return { action: "AGENT_IDENTITY_REQUIRED", reason: read ? "non_public_path" : "state_changing_method" };
  if (!id.verified) return { action: "TREAT_AS_VISITOR", budget: "VISITOR", challenge: false, reason: `claimed_${id.crawler.id}_not_verified` };
  if (id.crawler.purpose === "AI_TRAINING") return { action: "ROBOTS_POLICY", budget: "CRAWLER", challenge: false, crawler: id.crawler.id };
  return { action: "ALLOW_CRAWLER", budget: "CRAWLER", challenge: false, crawler: id.crawler.id };
}
