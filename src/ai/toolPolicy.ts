// Least-privilege tool gate for UV AI (AI Studio, UVA, UVChat bots, agents).
//
// Assumption (OWASP LLM01:2026/LLM03:2026, Agentic ASI01/ASI02): any model can be steered by text it reads.
// So the gate never asks the model whether a call is safe. It decides from server-side facts:
//  - the agent's allow-list (deny by default);
//  - the tool's capability class; MONEY, KEYS and ADMIN are never callable by any agent;
//  - tenant scope resolved server-side (args naming another tenant are refused);
//  - taint: once untrusted content (web page, email, document, other user's message, tool output)
//    has entered the context, side-effecting calls need a human approval bound to the exact args;
//  - per-session call budgets (cost harvesting / runaway loops);
//  - argument validation against a declared schema (no free-form "command" strings).
import { canonicalJson, digestOf, hmacSha256, randomToken, safeEqual, type Clock, systemClock } from "../common.ts";

export type Capability =
  | "READ_OWN" // read data of the calling user/tenant
  | "READ_PUBLIC" // fetch public web content (always taints the context)
  | "WRITE_OWN" // change the calling user's own data
  | "SEND_EXTERNAL" // email, message, webhook, HTTP POST to anywhere
  | "EXECUTE_CODE" // sandboxed code execution
  | "MONEY" // wallet, payments, balances — never agent-callable
  | "KEYS" // signing keys, credentials, secrets — never agent-callable
  | "ADMIN"; // internal operator consoles / cross-tenant — never agent-callable

export const NEVER_AGENT_CALLABLE: ReadonlySet<Capability> = new Set(["MONEY", "KEYS", "ADMIN"]);
const SIDE_EFFECT: ReadonlySet<Capability> = new Set(["WRITE_OWN", "SEND_EXTERNAL", "EXECUTE_CODE"]);
const TAINTING: ReadonlySet<Capability> = new Set(["READ_PUBLIC", "EXECUTE_CODE"]);

export type ArgType = "string" | "integer" | "boolean" | "tenant_id" | "url";

export interface ToolSpec {
  name: string;
  capability: Capability;
  args: Record<string, { type: ArgType; maxLen?: number; required?: boolean }>;
  /** For SEND_EXTERNAL / READ_PUBLIC: allowed destination hosts (exact match). Empty = none. */
  allowedHosts?: string[];
  /** Output of this tool is untrusted data (taints the context). Defaults by capability. */
  outputUntrusted?: boolean;
}

export interface AgentPolicy {
  agentId: string;
  allowedTools: string[];
  maxCallsPerSession: number;
  maxSideEffectsPerSession: number;
  /** UVA/consumer assistants: EVERY side effect needs the user's own confirmation, tainted or not. */
  confirmEverySideEffect?: boolean;
}

export interface SessionState {
  sessionId: string;
  tenantId: string; // resolved server-side from the authenticated principal
  principalId: string;
  tainted: boolean;
  taintSources: string[];
  calls: number;
  sideEffects: number;
}

export type GateDecision =
  | { decision: "ALLOW"; argsDigest: string }
  | { decision: "NEEDS_APPROVAL"; argsDigest: string; reason: string }
  | { decision: "DENY"; reason: string };

export function newSession(sessionId: string, tenantId: string, principalId: string): SessionState {
  return { sessionId, tenantId, principalId, tainted: false, taintSources: [], calls: 0, sideEffects: 0 };
}

export function markTainted(s: SessionState, source: string): void {
  s.tainted = true;
  if (s.taintSources.length < 32) s.taintSources.push(source);
}

function validateArgs(spec: ToolSpec, args: Record<string, unknown>, s: SessionState): string | null {
  for (const k of Object.keys(args)) if (!Object.hasOwn(spec.args, k)) return `unknown_arg:${k}`; // hasOwn: `in` accepts "constructor" etc.
  for (const [k, a] of Object.entries(spec.args)) {
    const v = Object.hasOwn(args, k) ? args[k] : undefined;
    if (v === undefined) {
      if (a.required) return `missing_arg:${k}`;
      continue;
    }
    switch (a.type) {
      case "integer":
        if (!Number.isSafeInteger(v)) return `bad_arg:${k}`;
        break;
      case "boolean":
        if (typeof v !== "boolean") return `bad_arg:${k}`;
        break;
      case "string":
        if (typeof v !== "string" || v.length > (a.maxLen ?? 4000)) return `bad_arg:${k}`;
        break;
      case "tenant_id":
        if (v !== s.tenantId) return `cross_tenant:${k}`;
        break;
      case "url": {
        if (typeof v !== "string") return `bad_arg:${k}`;
        let u: URL;
        try {
          u = new URL(v);
        } catch {
          return `bad_url:${k}`;
        }
        if (u.protocol !== "https:") return `url_scheme:${k}`;
        if (u.username || u.password) return `url_credentials:${k}`;
        if (!(spec.allowedHosts ?? []).includes(u.host.toLowerCase())) return `host_not_allowed:${k}`;
        break;
      }
    }
  }
  return null;
}

export class ToolGate {
  private readonly tools = new Map<string, ToolSpec>();
  private readonly agents = new Map<string, AgentPolicy>();
  constructor(tools: ToolSpec[], agents: AgentPolicy[]) {
    for (const t of tools) {
      if (this.tools.has(t.name)) throw new Error(`duplicate tool ${t.name}`);
      this.tools.set(t.name, t);
    }
    for (const a of agents) {
      for (const n of a.allowedTools) {
        const t = this.tools.get(n);
        if (!t) throw new Error(`agent ${a.agentId} allows unknown tool ${n}`);
        // Configuration-time refusal: an allow-list can never contain MONEY/KEYS/ADMIN tools.
        if (NEVER_AGENT_CALLABLE.has(t.capability)) throw new Error(`agent ${a.agentId} may not hold ${t.capability} tool ${n}`);
      }
      this.agents.set(a.agentId, a);
    }
  }

  spec(name: string): ToolSpec | undefined {
    return this.tools.get(name);
  }

  evaluate(agentId: string, s: SessionState, toolName: string, args: Record<string, unknown>): GateDecision {
    const agent = this.agents.get(agentId);
    if (!agent) return { decision: "DENY", reason: "unknown_agent" };
    const spec = this.tools.get(toolName);
    if (!spec || !agent.allowedTools.includes(toolName)) return { decision: "DENY", reason: "tool_not_allowed" };
    if (NEVER_AGENT_CALLABLE.has(spec.capability)) return { decision: "DENY", reason: "capability_forbidden" };
    if (s.calls >= agent.maxCallsPerSession) return { decision: "DENY", reason: "call_budget" };
    const sideEffect = SIDE_EFFECT.has(spec.capability);
    if (sideEffect && s.sideEffects >= agent.maxSideEffectsPerSession) return { decision: "DENY", reason: "side_effect_budget" };
    if (typeof args !== "object" || args === null || Array.isArray(args)) return { decision: "DENY", reason: "args_not_object" };
    // Inherited values are invisible to the checks and the digest, but not to the tool that reads them.
    const proto = Object.getPrototypeOf(args);
    if (proto !== null && proto !== Object.prototype) return { decision: "DENY", reason: "args_not_plain_object" };
    const bad = validateArgs(spec, args, s);
    if (bad) return { decision: "DENY", reason: bad };
    let argsDigest: string;
    try {
      argsDigest = digestOf({ tool: toolName, args, session: s.sessionId });
    } catch {
      return { decision: "DENY", reason: "args_not_canonical" };
    }
    s.calls++;
    // SEND_EXTERNAL always needs a human; other side effects need one once the context is tainted.
    if (spec.capability === "SEND_EXTERNAL" || (sideEffect && (s.tainted || agent.confirmEverySideEffect))) {
      return { decision: "NEEDS_APPROVAL", argsDigest, reason: s.tainted ? "tainted_context" : spec.capability === "SEND_EXTERNAL" ? "external_send" : "user_confirmation_required" };
    }
    if (sideEffect) s.sideEffects++;
    return { decision: "ALLOW", argsDigest };
  }

  /** Call after the tool ran: tainting tools mark the session. */
  afterCall(s: SessionState, toolName: string): void {
    const spec = this.tools.get(toolName);
    if (!spec) return;
    if (spec.outputUntrusted ?? TAINTING.has(spec.capability)) markTainted(s, `tool:${toolName}`);
  }
}

/**
 * Human approval bound to the exact tool call (session, tool, canonical args). Approving
 * "send summary to alice@" cannot be reused to send something else, or twice.
 */
export class ApprovalTokens {
  private readonly used = new Set<string>();
  private readonly key: Uint8Array;
  private readonly clock: Clock;
  constructor(key: Uint8Array, clock: Clock = systemClock) {
    if (key.length < 32) throw new RangeError("approval key must be >= 32 bytes");
    this.key = key;
    this.clock = clock;
  }
  issue(argsDigest: string, approverId: string, ttlMs = 5 * 60_000): string {
    const body = Buffer.from(canonicalJson({ id: randomToken(12), d: argsDigest, by: approverId, exp: this.clock.nowMs() + ttlMs })).toString("base64url");
    return `${body}.${hmacSha256(this.key, `uv.ai.approval.v1.${body}`).toString("base64url")}`;
  }
  consume(token: string, argsDigest: string, sessionPrincipal: string): { ok: boolean; reason: string } {
    const [body, mac] = token.split(".");
    if (!body || !mac) return { ok: false, reason: "format" };
    if (!safeEqual(Buffer.from(mac, "base64url"), hmacSha256(this.key, `uv.ai.approval.v1.${body}`))) return { ok: false, reason: "mac" };
    const b = JSON.parse(Buffer.from(body, "base64url").toString("utf8")) as { id: string; d: string; by: string; exp: number };
    if (this.used.has(b.id)) return { ok: false, reason: "replay" };
    if (this.clock.nowMs() > b.exp) return { ok: false, reason: "expired" };
    if (b.by !== sessionPrincipal) return { ok: false, reason: "approver_not_principal" };
    if (!safeEqual(Buffer.from(b.d), Buffer.from(argsDigest))) return { ok: false, reason: "args_mismatch" };
    this.used.add(b.id);
    return { ok: true, reason: "ok" };
  }
}
