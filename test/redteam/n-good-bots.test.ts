// FALSE-POSITIVE GUARD (n): good bots must pass (project decision 2026-12-11).
// AI-defense / Defender must never block verified search engines or AI search/assistant crawlers by default,
// on UV sites and on customer sites built with UV AI, Domains and Deploy. A failure here means the defense
// is hurting SEO. Each title: "N <family>: <case> -> <expected>".
import { test } from "node:test";
import assert from "node:assert/strict";
import { crawlerDecision, identifyCrawler, GOOD_CRAWLERS, type CrawlerEvidence } from "../../src/abuse/crawlerPolicy.ts";

const RANGES: Record<string, string[]> = {
  "https://developers.google.com/static/search/apis/ipranges/googlebot.json": ["66.249.66.1"],
  "https://www.bing.com/toolbox/bingbot.json": ["157.55.39.10"],
  "https://openai.com/searchbot.json": ["20.0.0.5"],
  "https://openai.com/chatgpt-user.json": ["20.0.0.6"],
  "https://openai.com/gptbot.json": ["20.0.0.7"],
  "https://www.perplexity.ai/perplexitybot.json": ["44.0.0.8"],
  "https://www.perplexity.ai/perplexity-user.json": ["44.0.0.9"],
};
const inRanges = (url: string, ip: string) => (RANGES[url] ?? []).includes(ip);
const GET = { method: "GET", path: "/" };
const ev = (userAgent: string, ip: string, extra: Partial<CrawlerEvidence> = {}): CrawlerEvidence => ({ userAgent, ip, inPublishedRanges: inRanges, ...extra });

test("N search: verified Googlebot (forward-confirmed reverse DNS) -> ALLOW_CRAWLER, own budget, no challenge", () => {
  const d = crawlerDecision(ev("Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", "66.249.66.1", { rdns: { ptr: "crawl-66-249-66-1.googlebot.com.", forwardIps: ["66.249.66.1"] }, inPublishedRanges: () => false }), GET);
  assert.deepEqual(d, { action: "ALLOW_CRAWLER", budget: "CRAWLER", challenge: false, crawler: "googlebot" });
});

test("N search: verified Googlebot via Google's published IP ranges, and smartphone Googlebot -> ALLOW_CRAWLER", () => {
  for (const ua of ["Mozilla/5.0 (compatible; Googlebot/2.1)", "Mozilla/5.0 (Linux; Android 6.0.1; Nexus 5X) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36 (compatible; Googlebot/2.1)"]) {
    assert.equal(crawlerDecision(ev(ua, "66.249.66.1"), GET).action, "ALLOW_CRAWLER", ua);
  }
});

test("N search: verified Bingbot (published ranges) and Applebot (reverse DNS) -> ALLOW_CRAWLER", () => {
  assert.equal(crawlerDecision(ev("Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)", "157.55.39.10"), GET).action, "ALLOW_CRAWLER");
  assert.equal(crawlerDecision(ev("Mozilla/5.0 (Macintosh) Applebot/0.1", "17.0.0.1", { rdns: { ptr: "17-0-0-1.applebot.apple.com", forwardIps: ["17.0.0.1"] } }), GET).action, "ALLOW_CRAWLER");
});

test("N ai-search: verified OAI-SearchBot, ChatGPT-User, PerplexityBot, Perplexity-User -> ALLOW_CRAWLER", () => {
  for (const [ua, ip] of [["OAI-SearchBot/1.0; +https://openai.com/searchbot", "20.0.0.5"], ["Mozilla/5.0 ChatGPT-User/1.0", "20.0.0.6"], ["PerplexityBot/1.0", "44.0.0.8"], ["Perplexity-User/1.0", "44.0.0.9"]]) {
    assert.equal(crawlerDecision(ev(ua, ip), GET).action, "ALLOW_CRAWLER", ua);
  }
});

test("N ai-search: ChatGPT agent verified by Web Bot Auth signature (RFC 9421) -> ALLOW_CRAWLER", () => {
  const d = identifyCrawler(ev("Mozilla/5.0 ChatGPT-User/1.0", "203.0.113.9", { webBotAuth: { verified: true, signatureAgent: "https://chatgpt.com" } }));
  assert.deepEqual({ v: d.verified, m: d.method }, { v: true, m: "WEB_BOT_AUTH" });
});

test("N ai-search: Claude-SearchBot / Claude-User (no published IP list) -> never blocked: visitor limits, no challenge", () => {
  for (const ua of ["Claude-SearchBot/1.0", "Claude-User/1.0"]) {
    const d = crawlerDecision(ev(ua, "198.51.100.4"), GET);
    assert.equal(d.action, "TREAT_AS_VISITOR", ua);
    assert.equal((d as { challenge: boolean }).challenge, false);
  }
});

test("N training: verified GPTBot / ClaudeBot / CCBot -> ROBOTS_POLICY (site's robots.txt decides), never a default block", () => {
  assert.equal(crawlerDecision(ev("GPTBot/1.1", "20.0.0.7"), GET).action, "ROBOTS_POLICY");
  for (const ua of ["ClaudeBot/1.0", "CCBot/2.0"]) assert.notEqual(crawlerDecision(ev(ua, "198.51.100.5"), GET).action, "AGENT_IDENTITY_REQUIRED", ua);
});

test("N spoof: 'Googlebot' UA from a random IP -> TREAT_AS_VISITOR (no crawler privileges, but not blocked)", () => {
  const d = crawlerDecision(ev("Mozilla/5.0 (compatible; Googlebot/2.1)", "192.0.2.77", { rdns: { ptr: "crawl.googlebot.com.evil.example", forwardIps: ["192.0.2.77"] } }), GET);
  assert.equal(d.action, "TREAT_AS_VISITOR");
  // PTR that is not forward-confirmed does not verify either.
  assert.equal(identifyCrawler(ev("Googlebot/2.1", "192.0.2.78", { rdns: { ptr: "crawl-1.googlebot.com", forwardIps: ["66.249.66.1"] }, inPublishedRanges: () => false })).verified, false);
});

test("N actions: even a verified crawler that POSTs or opens account/wallet/admin paths -> AGENT_IDENTITY_REQUIRED", () => {
  const g = ev("Googlebot/2.1", "66.249.66.1");
  assert.equal(crawlerDecision(g, { method: "POST", path: "/contact" }).action, "AGENT_IDENTITY_REQUIRED");
  for (const path of ["/api/v1/projects", "/wallet", "/admin", "/account/settings", "/oauth/consent"]) assert.equal(crawlerDecision(g, { method: "GET", path }).action, "AGENT_IDENTITY_REQUIRED", path);
});

test("N registry: every good-crawler entry names a vendor source and has a purpose; no search/AI-search crawler is classed as training", () => {
  for (const c of GOOD_CRAWLERS) {
    assert.match(c.source, /^https:\/\//, c.id);
    if (["googlebot", "bingbot", "applebot", "oai-searchbot", "chatgpt-user", "perplexitybot", "claude-searchbot", "claude-user"].includes(c.id)) assert.notEqual(c.purpose, "AI_TRAINING", c.id);
  }
});

// Class M and agent identity must not touch public crawling.
import { scanHtml } from "../../src/ai/hiddenContent.ts";
test("N seo: SEO markup a site serves to crawlers (meta description, JSON-LD, hreflang) raises no injection findings", () => {
  const r = scanHtml(`<head><meta name="description" content="United Valuta Cloud: backend infrastructure for apps."><script type="application/ld+json">{"@type":"Organization","name":"United Valuta"}</script><link rel="alternate" hreflang="de" href="https://unitedvaluta.com/de"></head><body><h1>United Valuta Cloud</h1></body>`);
  assert.deepEqual(r.findings, []);
});
