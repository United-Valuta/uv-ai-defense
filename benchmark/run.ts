// United Valuta AI Threat Defense — open red-team benchmark runner.
// Runs every red-team suite, assigns stable attack ids (UVTD-<class>-<nn>, by order in file), and writes
// a reproducible evidence record: Node version, git commit, fuzz seed/iterations, SHA-256 of every
// source and test file, per-attack outcome, and a digest over the whole record.
// Usage: node benchmark/run.ts [--out benchmark/results/<name>.json]
// Re-run with the same commit, UV_FUZZ_SEED and UV_FUZZ_ITERS to reproduce the same outcomes.
import { run } from "node:test";
import { readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join, relative, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { execFileSync } from "node:child_process";
import { canonicalJson, sha256Hex } from "../src/common.ts";
import { SDK_NAME, SDK_VERSION } from "../src/index.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const CLASSES: Record<string, { cls: string; title: string; refs: string[] }> = {
  "d-uv-ai-injection-tools-leaks.test.ts": { cls: "D", title: "Prompt injection, tool abuse and data leaks", refs: ["OWASP LLM01/02/03/08/10:2026", "OWASP ASI01/02/03", "ATLAS AML.T0051, AML.T0053, AML.T0086"] },
  "l-agent-identity.test.ts": { cls: "L", title: "AI agent identity: sub/act delegation, transaction tokens, RFC 9421 signed requests, effect check", refs: ["RFC 8693", "RFC 9421", "draft-ietf-oauth-transaction-tokens-11", "RFC 7638", "arXiv 2612.04826 (OverReach)"] },
  "m-prompt-injection-agent-tools.test.ts": { cls: "M", title: "Prompt injection + agent-tool abuse: MCP tool poisoning, rug pull, shadowing, tool-output injection, hidden text in documents and mail", refs: ["OWASP LLM01:2025 Prompt Injection", "MCP specification 2026-07-28 (security considerations)", "ATLAS AML.T0051", "RFC 8601 / DMARC RFC 7489"] },
  "n-good-bots.test.ts": { cls: "N", title: "False-positive guard: verified Googlebot, Bingbot, Applebot and AI search/assistant crawlers must pass; spoofed claims get visitor limits; actions need agent identity", refs: ["Google: verifying Googlebot", "Bing: verify Bingbot", "OpenAI bots", "Perplexity bots", "Anthropic crawlers", "project decision 2026-12-11"] },
  "ah-rule-of-two-camel.test.ts": { cls: "AH", title: "Rule of Two and control/data separation", refs: ["Meta Agents Rule of Two (2025-10-31)", "arXiv 2503.18813 (CaMeL)"] },
  "at-structural-defence.test.ts": { cls: "AT", title: "Structural defence: capped outbound links, MCP server-level text and names, strict tool arguments", refs: ["CaMeL (arXiv 2503.18813)", "OWASP LLM01:2026"] },
};

/** Variant families added 2026-12-11 (file k), scored separately so a regression shows per family. */
const VARIANT_FAMILIES: Record<string, RegExp> = {};

/** Eight deepfake-defense layers, mapped onto red-team tests (file + title pattern). */
const DEEPFAKE_LAYERS: Record<string, { title: string; match: [string, RegExp][] }> = {}; // KYC layers are not part of the public export

function walk(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? walk(join(dir, e.name)) : [join(dir, e.name)]));
}

const files = Object.keys(CLASSES).map((f) => join(root, "test", "redteam", f));
const outcomes: { id: string; file: string; name: string; outcome: "PASS" | "FAIL"; ms: number }[] = [];
const counters: Record<string, number> = {};

const stream = run({ files, concurrency: 1 });
for await (const ev of stream) {
  if (ev.type !== "test:pass" && ev.type !== "test:fail") continue;
  const d = ev.data as { name: string; file?: string; nesting: number; details: { duration_ms: number } };
  if (d.nesting !== 0 || !d.file) continue;
  const base = d.file.split(/[\\/]/).pop()!;
  const c = CLASSES[base];
  if (!c) continue;
  counters[base] = (counters[base] ?? 0) + 1;
  outcomes.push({ id: `UVTD-${c.cls}-${String(counters[base]).padStart(2, "0")}`, file: base, name: d.name, outcome: ev.type === "test:pass" ? "PASS" : "FAIL", ms: Math.round(d.details.duration_ms) });
}
outcomes.sort((a, b) => a.id.localeCompare(b.id));

let commit = "UNKNOWN";
let dirty = true;
try {
  commit = execFileSync("git", ["-C", root, "rev-parse", "HEAD"], { encoding: "utf8" }).trim();
  dirty = execFileSync("git", ["-C", root, "status", "--porcelain", "--", "."], { encoding: "utf8" }).trim() !== "";
} catch {
  /* not a git checkout */
}
const manifest = Object.fromEntries(
  [...walk(join(root, "src")), ...walk(join(root, "test"))].filter((f) => f.endsWith(".ts")).sort().map((f) => [relative(root, f).replace(/\\/g, "/"), sha256Hex(readFileSync(f))]),
);
const record = {
  product: SDK_NAME,
  sdkVersion: SDK_VERSION,
  benchmark: "uvtd-redteam",
  classes: Object.fromEntries(Object.values(CLASSES).map((c) => [c.cls, { title: c.title, refs: c.refs }])),
  environment: { node: process.version, platform: process.platform, arch: process.arch },
  source: { commit, dirty, manifest },
  fuzz: { seed: Number(process.env.UV_FUZZ_SEED ?? 0xc0ffee), iterations: Number(process.env.UV_FUZZ_ITERS ?? 2000) },
  deepfakeLayers: Object.fromEntries(Object.entries(DEEPFAKE_LAYERS).map(([k, l]) => {
    const hits = outcomes.filter((o) => l.match.some(([file, re]) => o.file === file && re.test(o.name)));
    return [k, { title: l.title, tests: hits.length, defended: hits.filter((o) => o.outcome === "PASS").length, ids: hits.map((o) => o.id) }];
  })),
  variantFamilies: Object.fromEntries(Object.entries(VARIANT_FAMILIES).map(([k, re]) => {
    const hits = outcomes.filter((o) => o.file === "k-deepfake-variants.test.ts" && re.test(o.name));
    return [k, { tests: hits.length, defended: hits.filter((o) => o.outcome === "PASS").length }];
  })),
  // Class M: every case names its defense in the title ("M <family>: <attack> -> <defense>").
  injectionCases: outcomes.filter((o) => o.file === "m-prompt-injection-agent-tools.test.ts").map((o) => {
    const m = /^M ([a-z-]+): (.*?) -> (.*)$/.exec(o.name);
    return { id: o.id, family: m?.[1] ?? "?", attack: m?.[2] ?? o.name, defense: m?.[3] ?? "UNSTATED", outcome: o.outcome };
  }),
  summary: { attacks: outcomes.length, defended: outcomes.filter((o) => o.outcome === "PASS").length, failed: outcomes.filter((o) => o.outcome === "FAIL").length },
  // Timings are excluded from the digest: they vary per machine, outcomes must not.
  outcomes,
};
const digest = sha256Hex(canonicalJson({ ...record, outcomes: outcomes.map(({ ms: _ms, ...o }) => o) }));
const final = { ...record, recordDigest: digest, generatedAt: new Date().toISOString() };
const outArg = process.argv.indexOf("--out");
const out = outArg > 0 ? process.argv[outArg + 1] : join(root, "benchmark", "results", "latest.json");
mkdirSync(dirname(out), { recursive: true });
writeFileSync(out, JSON.stringify(final, null, 1) + "\n");
for (const [k, l] of Object.entries(final.deepfakeLayers)) console.log(`  ${k} ${l.defended}/${l.tests}  ${l.title}`);
for (const fam of [...new Set(final.injectionCases.map((c) => c.family))]) { const cs = final.injectionCases.filter((c) => c.family === fam); console.log(`  injection ${fam}: ${cs.filter((c) => c.outcome === "PASS").length}/${cs.length}`); }
if (final.injectionCases.some((c) => c.defense === "UNSTATED")) { console.error("class M case without a stated defense"); process.exit(1); }
for (const [k, v] of Object.entries(final.variantFamilies)) console.log(`  variant ${k}: ${v.defended}/${v.tests}`);
console.log(`${SDK_NAME} benchmark: ${final.summary.defended}/${final.summary.attacks} attacks defended, failed=${final.summary.failed}, commit=${commit.slice(0, 8)}${dirty ? "+dirty" : ""}, digest=${digest.slice(0, 16)}`);
process.exit(final.summary.failed ? 1 : 0);
