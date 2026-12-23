# United Valuta AI Defense (open core)

Defensive building blocks against AI-enabled attacks on apps and AI assistants, written in TypeScript with zero
runtime dependencies. This is the open part of the AI defences United Valuta uses internally.

> **Status: preview (0.x).** Tested internally with an automated red-team corpus. Not independently audited, not
> certified, and not "AI-proof": no software can promise to stop every AI-enabled attack. Read the status matrix
> in [STATUS.md](STATUS.md) before relying on anything here.

## What is in this repository
| Area | Modules | What it does |
|---|---|---|
| Prompt-injection defence | `src/ai/promptAssembly.ts`, `untrustedText.ts`, `hiddenContent.ts` | Untrusted text (web pages, documents, mail, tool output) is only ever placed in a fenced data slot with an unguessable boundary, never in the instruction channel; hidden channels (CSS-hidden text, invisible Unicode) are removed and reported |
| Tool safety for AI agents | `src/ai/toolPolicy.ts`, `mcpGuard.ts` | Deny-by-default tool allow-lists, taint tracking, per-session budgets, human approval bound to the exact call; MCP tool descriptors and server-level text (instructions, prompts, resource lists) are pinned and re-checked (rug-pull detection); resource lists can instead be approved per class, with the separate result `OK_DATA_ONLY` |
| Separation of plan and data | `src/ai/ruleOfTwo.ts` | The plan is fixed before untrusted data is read; untrusted data can fill data arguments but cannot choose the tool, the recipient or another control argument without the user's confirmation |
| Capped outbound links | `src/ai/outbound.ts` | Limits how much data a URL can carry out of a session that has read untrusted content: per URL, and per session when you pass a budget |
| Output safety and audit | `src/ai/outputFilter.ts`, `auditLog.ts` | Secret redaction and exfiltration markup removal; a hash-chained, tamper-evident audit log |
| Agent identity | `src/agents/*` | Agent identity and delegation (RFC 8693 style), signed agent requests, mandates, DPoP-bound tokens; agents cannot hold money, key or admin capabilities |
| Crawler policy | `src/abuse/crawlerPolicy.ts` | Separates verified search/AI crawlers from impersonators and keeps action paths closed to bots |
| Probe suite | `src/probes/runSuite.ts` | Benign canary probes to test your own LLM endpoint or MCP server (no exploit payloads) |
| Red-team corpus | `test/`, `benchmark/run.ts` | Attack cases with the defence each one exercises; the benchmark writes a reproducible, digest-stamped record |

## What is deliberately NOT in this repository
Production detection pattern lists, thresholds, calibration data, identity-verification (KYC) internals, risk
scores, models and weights, and threat-intelligence data. Publishing them would help attackers tune around them.
The public build ships a small baseline pattern set (`src/ai/patterns.ts`); the main defences here are structural
and do not depend on patterns.

## What the measurements say (read before relying on it)
- **LAB benchmark:** 81/81 cases of our own red-team corpus are defended (`npm run benchmark`). This is a LAB result on
  cases we wrote ourselves, not a field result.
- **Pattern detection catches only part of real attacks.** We measured our pattern layer on public research
  benchmarks (AgentDojo, InjecAgent, BIPIA). It flagged only a minority of the injection cases, from about half on one
  set down to none on another, with no false alarms. Pattern matching is therefore a weak signal, not the defence.
- **The structural defence is the core:** untrusted data only in the data slot, taint tracking, tool allow-lists,
  a plan fixed before untrusted data is read, per-session budgets, approvals bound to the exact call, and capped
  outbound links. These do not depend on recognising the attack text.
- **What stays possible:** these modules only work where your application calls them. A capped link can still carry a
  small amount of data. You choose the caps; measure your own ordinary links first.
- Not "AI-proof" and not unbreakable: new attack techniques can and will bypass parts of this. Report them (below).

## Use
Requires Node.js 22.18 or later (TypeScript type stripping).
```
npm test             # unit + red-team tests
npm run benchmark    # writes benchmark/results/latest.json
```

## Security
Report vulnerabilities privately: see [SECURITY.md](SECURITY.md), mail security@unitedvaluta.com, or follow the
coordinated disclosure policy at https://unitedvaluta.com/security/disclosure (machine-readable contact:
https://unitedvaluta.com/.well-known/security.txt). Release files are signed from v0.1.2-preview.1
on. How to check them: [RELEASE_SIGNING.md](RELEASE_SIGNING.md).

## Licence
Apache-2.0 OR MIT, at your option. See [LICENSE-APACHE](LICENSE-APACHE), [LICENSE-MIT](LICENSE-MIT) and [NOTICE](NOTICE).
