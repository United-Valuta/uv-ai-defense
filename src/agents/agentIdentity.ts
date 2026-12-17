// UV agent identity and authorization (reference implementation for the Auth lane; CONCEPT/SOURCE_READY).
// An AI agent never acts as the user. It acts FOR the user, visibly, with a narrower grant:
//
//  1. Registry      every agent has its own identity (agentId, tenant, owner, Ed25519 key). No shared keys.
//  2. Grant         a human approves a delegation with passkey step-up: which agent, which scopes, which
//                   resources, until when. Money-moving scopes are NOT delegable: an agent may prepare a
//                   payment, only the human confirms it in the app (deepfake layer L5).
//  3. Exchange      RFC 8693 token exchange → short-lived delegated token { sub: user, act: { sub: agent } }
//                   bound to the agent key (cnf.jkt). No re-delegation (nested act) by default.
//  4. Txn-Token     per action, a transaction token (draft-ietf-oauth-transaction-tokens-11): ≤60 s, one
//                   audience, one scope, tctx.actionDigest = digest of the exact action (confused-deputy guard).
//  5. Signature     every agent request is signed with the agent key (RFC 9421): @method, @target-uri,
//                   content-digest, txn-token; created/expires/nonce; keyid = cnf.jkt; replay-checked.
//  6. Verify        resource servers check all of the above AND re-check the live grant (revocation is
//                   immediate), and only the top-level sub + current act count (RFC 8693 §4.1).
//  7. Effect        OverReach (arXiv 2612.04826): a permitted call can touch more than the grant; the
//                   resource server checks the resources a call actually touched against the grant.
import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify, type KeyObject } from "node:crypto";
import { canonicalJson, type Clock } from "../common.ts";

export type AgentStatus = "ACTIVE" | "SUSPENDED" | "REVOKED";
export interface AgentRecord {
  agentId: string;
  tenantId: string;
  ownerPrincipal: string;
  publicKey: KeyObject;
  status: AgentStatus;
  /** Who built/operates the agent. Missing = EXTERNAL (fail closed). */
  origin?: "UV_FIRST_PARTY" | "EXTERNAL";
}

/** Project decision 2026-12-11: no external (third-party) AI agents in phase 1. Not a runtime switch. */
export const EXTERNAL_AGENTS_ALLOWED_PHASE1 = false as const;

export interface DelegationGrant {
  grantId: string;
  tenantId: string;
  subject: string;
  agentId: string;
  scopes: string[];
  /** Resource ids the agent may touch; "*" is refused at creation. */
  resources: string[];
  expiresAtMs: number;
  revoked: boolean;
  approvedVia: "PASSKEY_STEP_UP";
}

/** Scopes an agent can never hold; the human confirms these in the app (L5). */
/** Both separators: this lane uses "wallet:send", UV Auth machine scopes use dots ("cloud.secrets.read"). */
export const NON_DELEGABLE_SCOPES = [/^wallet[:.](send|sign|export)/, /^payouts?\b/, /^treasury\b/, /^kyc[:.]decide/, /^admin\b/, /^auth[:.](factor|recovery)/, /^monetary\b/, /^billing[:.](pay|payment|method)/, /^pay[:.](charge|refund|payout|transfer)/];
export const MAX_DELEGATED_TOKEN_MS = 10 * 60_000;
export const MAX_TXN_TOKEN_MS = 60_000;
export const MAX_SIGNATURE_AGE_S = 60;

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest();

export function keyThumbprint(pub: KeyObject): string {
  const jwk = pub.export({ format: "jwk" }) as { crv: string; kty: string; x: string };
  // RFC 7638 for OKP: required members crv, kty, x in lexicographic order.
  return b64u(sha256(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })));
}

export function actionDigest(action: unknown): string {
  return b64u(sha256(`uv.agent.action.v1|${canonicalJson(action)}`));
}

function jwsSign(header: object, payload: object, key: KeyObject): string {
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  return `${input}.${b64u(sign(null, Buffer.from(input), key))}`;
}

function jwsVerify(token: string, key: KeyObject, typ: string): Record<string, any> | null {
  if (typeof token !== "string" || token.length > 8192) return null;
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  try {
    const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
    if (header.alg !== "EdDSA" || header.typ !== typ) return null;
    if (!verify(null, Buffer.from(`${parts[0]}.${parts[1]}`), key, Buffer.from(parts[2], "base64url"))) return null;
    const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    return payload && typeof payload === "object" ? payload : null;
  } catch {
    return null;
  }
}

export type Result<T> = ({ ok: true } & T) | { ok: false; reason: string };

export class AgentAuthority {
  readonly issuer: string;
  readonly publicKey: KeyObject;
  private readonly privateKey: KeyObject;
  private readonly agents: Map<string, AgentRecord>;
  private readonly grants: Map<string, DelegationGrant>;
  private readonly clock: Clock;
  constructor(issuer: string, agents: Map<string, AgentRecord>, grants: Map<string, DelegationGrant>, clock: Clock, keys = generateKeyPairSync("ed25519")) {
    this.issuer = issuer;
    this.agents = agents;
    this.grants = grants;
    this.clock = clock;
    this.privateKey = keys.privateKey;
    this.publicKey = keys.publicKey;
  }

  /** Grant creation is a human action (passkey step-up proven by the caller's Auth session). */
  createGrant(g: Omit<DelegationGrant, "revoked" | "approvedVia">, humanStepUpVerified: boolean): Result<{ grant: DelegationGrant }> {
    if (!humanStepUpVerified) return { ok: false, reason: "human_step_up_required" };
    const agent = this.agents.get(g.agentId);
    if (!agent || agent.status !== "ACTIVE") return { ok: false, reason: "agent_not_active" };
    if (agent.tenantId !== g.tenantId) return { ok: false, reason: "tenant_mismatch" };
    if (agent.origin !== "UV_FIRST_PARTY" && !EXTERNAL_AGENTS_ALLOWED_PHASE1) return { ok: false, reason: "external_agents_not_allowed_phase1" };
    if (!g.scopes.length || g.scopes.some((s) => NON_DELEGABLE_SCOPES.some((re) => re.test(s)))) return { ok: false, reason: "scope_not_delegable" };
    if (!g.resources.length || g.resources.some((r) => r === "*" || r.includes("*"))) return { ok: false, reason: "resources_must_be_explicit" };
    if (g.expiresAtMs <= this.clock.nowMs() || g.expiresAtMs - this.clock.nowMs() > 30 * 86_400_000) return { ok: false, reason: "grant_lifetime_invalid" };
    const grant: DelegationGrant = { ...g, scopes: [...g.scopes], resources: [...g.resources], revoked: false, approvedVia: "PASSKEY_STEP_UP" };
    this.grants.set(grant.grantId, grant);
    return { ok: true, grant };
  }

  /** RFC 8693 token exchange: subject = the user (from their Auth session), actor = the agent. */
  exchange(input: { grantId: string; subject: string; subjectTokenAct?: unknown; agentId: string; scopes: string[]; audience: string }): Result<{ token: string; expiresAtMs: number }> {
    if (input.subjectTokenAct !== undefined) return { ok: false, reason: "redelegation_not_allowed" };
    const g = this.grants.get(input.grantId);
    const now = this.clock.nowMs();
    if (!g || g.revoked || g.expiresAtMs <= now) return { ok: false, reason: "grant_invalid" };
    if (g.subject !== input.subject || g.agentId !== input.agentId) return { ok: false, reason: "grant_mismatch" };
    const agent = this.agents.get(input.agentId);
    if (!agent || agent.status !== "ACTIVE" || agent.tenantId !== g.tenantId) return { ok: false, reason: "agent_not_active" };
    if (!input.scopes.length || input.scopes.some((s) => !g.scopes.includes(s))) return { ok: false, reason: "scope_exceeds_grant" };
    const exp = Math.min(now + MAX_DELEGATED_TOKEN_MS, g.expiresAtMs);
    const token = jwsSign({ alg: "EdDSA", typ: "at+jwt" }, { iss: this.issuer, sub: g.subject, aud: input.audience, scope: input.scopes.join(" "), act: { sub: agent.agentId }, tenant: g.tenantId, grant: g.grantId, cnf: { jkt: keyThumbprint(agent.publicKey) }, iat: Math.floor(now / 1000), exp: Math.floor(exp / 1000), jti: b64u(randomBytes(16)) }, this.privateKey);
    return { ok: true, token, expiresAtMs: exp };
  }

  /** Transaction token for ONE action at ONE audience. */
  issueTxnToken(delegatedToken: string, req: { audience: string; scope: string; action: unknown }): Result<{ txnToken: string }> {
    const at = jwsVerify(delegatedToken, this.publicKey, "at+jwt");
    const now = this.clock.nowMs();
    if (!at || at.iss !== this.issuer) return { ok: false, reason: "delegated_token_invalid" };
    if (at.exp * 1000 <= now) return { ok: false, reason: "delegated_token_expired" };
    if (at.aud !== req.audience) return { ok: false, reason: "audience_mismatch" };
    if (!String(at.scope).split(" ").includes(req.scope)) return { ok: false, reason: "scope_exceeds_token" };
    const exp = Math.min(now + MAX_TXN_TOKEN_MS, at.exp * 1000);
    const txnToken = jwsSign({ alg: "EdDSA", typ: "txntoken+jwt" }, { iss: this.issuer, aud: req.audience, txn: b64u(randomBytes(16)), sub: at.sub, act: at.act, scope: req.scope, tenant: at.tenant, cnf: at.cnf, tctx: { actionDigest: actionDigest(req.action), grant: at.grant }, rctx: { agent: at.act.sub }, req_wl: this.issuer, iat: Math.floor(now / 1000), exp: Math.floor(exp / 1000) }, this.privateKey);
    return { ok: true, txnToken };
  }
}

// ---------------- RFC 9421 HTTP message signatures (agent side + verifier) ----------------

export interface AgentHttpRequest {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

const REQUIRED_COMPONENTS = ["@method", "@target-uri", "content-digest", "txn-token"];

export function contentDigest(body = ""): string {
  return `sha-256=:${createHash("sha256").update(body).digest("base64")}:`;
}

function componentValue(req: AgentHttpRequest, name: string): string | null {
  if (name === "@method") return req.method.toUpperCase();
  if (name === "@target-uri") return req.url;
  const v = Object.entries(req.headers).find(([k]) => k.toLowerCase() === name)?.[1];
  return v === undefined ? null : v.trim();
}

function signatureBase(req: AgentHttpRequest, components: string[], params: string): string | null {
  const lines: string[] = [];
  for (const c of components) {
    const v = componentValue(req, c);
    if (v === null || /[\r\n]/.test(v)) return null;
    lines.push(`"${c}": ${v}`);
  }
  lines.push(`"@signature-params": ${params}`);
  return lines.join("\n");
}

/** Agent-side signer (what a UV agent runtime does for every outbound request). */
export function signAgentRequest(req: AgentHttpRequest, key: { privateKey: KeyObject; publicKey: KeyObject }, nowS: number, opts: { components?: string[]; ttlS?: number; nonce?: string } = {}): AgentHttpRequest {
  const headers = { ...req.headers, "content-digest": contentDigest(req.body ?? "") };
  const r = { ...req, headers };
  const components = opts.components ?? REQUIRED_COMPONENTS;
  const params = `(${components.map((c) => `"${c}"`).join(" ")});created=${nowS};expires=${nowS + (opts.ttlS ?? 30)};nonce="${opts.nonce ?? b64u(randomBytes(16))}";keyid="${keyThumbprint(key.publicKey)}";alg="ed25519";tag="uv-agent"`;
  const base = signatureBase(r, components, params);
  if (!base) throw new Error("missing_component");
  const sig = sign(null, Buffer.from(base), key.privateKey).toString("base64");
  return { ...r, headers: { ...headers, "signature-input": `uva=${params}`, signature: `uva=:${sig}:` } };
}

export interface ReplayStore { claim(key: string, expiresAtS: number): boolean }
export class MemoryReplayStore implements ReplayStore {
  private readonly seen = new Map<string, number>();
  claim(key: string, expiresAtS: number): boolean {
    if (this.seen.has(key)) return false;
    this.seen.set(key, expiresAtS);
    return true;
  }
}

export interface VerifiedAgentCall { subject: string; agentId: string; tenantId: string; scope: string; txn: string; grantId: string }

/** Resource-server verification of one agent request. Fails closed on anything unexpected. */
export function verifyAgentRequest(
  req: AgentHttpRequest,
  expect: { audience: string; tenantId: string; scope: string; action: unknown },
  deps: { issuer: string; issuerKey: KeyObject; agents: Map<string, AgentRecord>; grants: Map<string, DelegationGrant>; replay: ReplayStore; clock: Clock },
): Result<{ call: VerifiedAgentCall }> {
  try {
    const nowMs = deps.clock.nowMs(), nowS = Math.floor(nowMs / 1000);
    const txnRaw = componentValue(req, "txn-token");
    if (!txnRaw) return { ok: false, reason: "txn_token_missing" };
    const t = jwsVerify(txnRaw, deps.issuerKey, "txntoken+jwt");
    if (!t || t.iss !== deps.issuer || t.req_wl !== deps.issuer) return { ok: false, reason: "txn_token_invalid" };
    if (t.exp <= nowS || t.iat > nowS + 5 || (t.exp - t.iat) * 1000 > MAX_TXN_TOKEN_MS) return { ok: false, reason: "txn_token_expired_or_too_long" };
    if (t.aud !== expect.audience) return { ok: false, reason: "audience_mismatch" };
    if (t.tenant !== expect.tenantId) return { ok: false, reason: "tenant_mismatch" };
    if (t.scope !== expect.scope) return { ok: false, reason: "scope_mismatch" };
    // RFC 8693 §4.1: only top-level claims + the CURRENT actor count. UV: nested actors are refused outright.
    if (!t.act || typeof t.act.sub !== "string") return { ok: false, reason: "actor_missing" };
    if (t.act.act !== undefined) return { ok: false, reason: "delegation_chain_not_allowed" };
    if (NON_DELEGABLE_SCOPES.some((re) => re.test(t.scope))) return { ok: false, reason: "scope_not_delegable" };
    if (t.tctx?.actionDigest !== actionDigest(expect.action)) return { ok: false, reason: "action_not_the_approved_action" };
    // Live state: a revoked agent or grant stops at once, whatever tokens are still in flight.
    const agent = deps.agents.get(t.act.sub);
    if (!agent || agent.status !== "ACTIVE" || agent.tenantId !== t.tenant) return { ok: false, reason: "agent_not_active" };
    const g = deps.grants.get(t.tctx?.grant);
    if (!g || g.revoked || g.expiresAtMs <= nowMs || g.agentId !== agent.agentId || g.subject !== t.sub || !g.scopes.includes(t.scope)) return { ok: false, reason: "grant_invalid" };
    // RFC 9421 signature by the agent key bound in cnf.jkt.
    const si = componentValue(req, "signature-input"), sg = componentValue(req, "signature");
    if (!si || !sg) return { ok: false, reason: "signature_missing" };
    const m = /^uva=\(([^)]*)\)(.*)$/.exec(si), s = /^uva=:([A-Za-z0-9+/=]+):$/.exec(sg);
    if (!m || !s) return { ok: false, reason: "signature_malformed" };
    const components = [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
    if (REQUIRED_COMPONENTS.some((c) => !components.includes(c))) return { ok: false, reason: "signature_components_incomplete" };
    const p = Object.fromEntries([...m[2].matchAll(/;([a-z]+)=("([^"]*)"|\d+)/g)].map((x) => [x[1], x[3] ?? Number(x[2])]));
    if (p.alg !== "ed25519" || p.tag !== "uv-agent") return { ok: false, reason: "signature_params_invalid" };
    if (p.keyid !== t.cnf?.jkt || p.keyid !== keyThumbprint(agent.publicKey)) return { ok: false, reason: "signature_key_not_bound" };
    if (typeof p.created !== "number" || typeof p.expires !== "number" || p.created > nowS + 5 || p.expires <= nowS || p.expires - p.created > MAX_SIGNATURE_AGE_S || nowS - p.created > MAX_SIGNATURE_AGE_S) return { ok: false, reason: "signature_window_invalid" };
    if (componentValue(req, "content-digest") !== contentDigest(req.body ?? "")) return { ok: false, reason: "content_digest_mismatch" };
    const base = signatureBase(req, components, `(${m[1]})${m[2]}`);
    if (!base || !verify(null, Buffer.from(base), agent.publicKey, Buffer.from(s[1], "base64"))) return { ok: false, reason: "signature_invalid" };
    if (typeof p.nonce !== "string" || !deps.replay.claim(`${agent.agentId}|${p.nonce}`, p.expires)) return { ok: false, reason: "signature_replayed" };
    if (!deps.replay.claim(`txn|${t.txn}`, t.exp)) return { ok: false, reason: "txn_token_replayed" };
    return { ok: true, call: { subject: t.sub, agentId: agent.agentId, tenantId: t.tenant, scope: t.scope, txn: t.txn, grantId: g.grantId } };
  } catch {
    return { ok: false, reason: "verification_error" };
  }
}

/** Effect check (OverReach): every resource a permitted call touched must be inside the grant. */
export function checkEffect(grant: DelegationGrant, touchedResourceIds: string[]): Result<{ touched: number }> {
  const outside = touchedResourceIds.filter((r) => !grant.resources.includes(r));
  return outside.length ? { ok: false, reason: `over_reach:${outside.slice(0, 5).join(",")}` } : { ok: true, touched: touchedResourceIds.length };
}

export { createPublicKey };
