// RED TEAM (l): AI agents acting for a UV user. An agent must be identifiable (own key), act only under a
// human-approved, narrow grant (RFC 8693 sub/act), per action with a transaction token bound to the exact
// action, and sign every request (RFC 9421). Every attack below must be refused.
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { ManualClock } from "../../src/common.ts";
import { AgentAuthority, MemoryReplayStore, signAgentRequest, verifyAgentRequest, checkEffect, type AgentRecord, type DelegationGrant, type AgentHttpRequest } from "../../src/agents/agentIdentity.ts";

const ISS = "https://auth.unitedvaluta.com", AUD = "https://cloud.unitedvaluta.com/api";
const ACTION = { kind: "PROJECT_DB_READ", project: "prj_1", table: "orders", limit: 50 };

function world() {
  const clock = new ManualClock(1_800_000_000_000);
  const agentKey = generateKeyPairSync("ed25519");
  const agents = new Map<string, AgentRecord>([["agt_1", { agentId: "agt_1", tenantId: "org_1", ownerPrincipal: "uvu_1", publicKey: agentKey.publicKey, status: "ACTIVE", origin: "UV_FIRST_PARTY" }]]);
  const grants = new Map<string, DelegationGrant>();
  const auth = new AgentAuthority(ISS, agents, grants, clock);
  const g = auth.createGrant({ grantId: "grt_1", tenantId: "org_1", subject: "uvu_1", agentId: "agt_1", scopes: ["project:db:read", "project:logs:read"], resources: ["prj_1"], expiresAtMs: clock.nowMs() + 86_400_000 }, true);
  assert.equal(g.ok, true);
  const replay = new MemoryReplayStore();
  const deps = () => ({ issuer: ISS, issuerKey: auth.publicKey, agents, grants, replay, clock });
  const tokenFor = (scope = "project:db:read", action: unknown = ACTION) => {
    const ex = auth.exchange({ grantId: "grt_1", subject: "uvu_1", agentId: "agt_1", scopes: ["project:db:read"], audience: AUD });
    assert.ok(ex.ok);
    const tt = auth.issueTxnToken((ex as { token: string }).token, { audience: AUD, scope, action });
    assert.ok(tt.ok, JSON.stringify(tt));
    return (tt as { txnToken: string }).txnToken;
  };
  const request = (txn: string, key = agentKey, body = JSON.stringify(ACTION), opts = {}): AgentHttpRequest =>
    signAgentRequest({ method: "POST", url: `${AUD}/db/query`, headers: { "txn-token": txn, "content-type": "application/json" }, body }, key, Math.floor(clock.nowMs() / 1000), opts);
  const expect = { audience: AUD, tenantId: "org_1", scope: "project:db:read", action: ACTION };
  return { clock, agentKey, agents, grants, auth, deps, tokenFor, request, expect };
}

test("L agent: a registered agent with a human grant, a txn-token and a signed request is accepted once; sub=user, act=agent", () => {
  const w = world();
  const req = w.request(w.tokenFor());
  const r = verifyAgentRequest(req, w.expect, w.deps());
  assert.equal(r.ok, true, JSON.stringify(r));
  assert.deepEqual({ s: (r as any).call.subject, a: (r as any).call.agentId }, { s: "uvu_1", a: "agt_1" });
  assert.equal((verifyAgentRequest(req, w.expect, w.deps()) as any).reason, "signature_replayed");
});

test("L agent: money, wallet, KYC decisions, factors and admin can never be delegated to an agent", () => {
  const w = world();
  for (const scope of ["wallet:send", "wallet:sign", "payout:create", "treasury:move", "kyc:decide", "auth:factor:add", "admin:users", "monetary:policy"]) {
    const r = w.auth.createGrant({ grantId: `g_${scope}`, tenantId: "org_1", subject: "uvu_1", agentId: "agt_1", scopes: [scope], resources: ["prj_1"], expiresAtMs: w.clock.nowMs() + 60_000 }, true);
    assert.deepEqual(r, { ok: false, reason: "scope_not_delegable" }, scope);
  }
});

test("L agent: a grant needs a human passkey step-up, explicit resources and a bounded lifetime", () => {
  const w = world();
  const base = { grantId: "g2", tenantId: "org_1", subject: "uvu_1", agentId: "agt_1", scopes: ["project:db:read"], resources: ["prj_1"], expiresAtMs: w.clock.nowMs() + 60_000 };
  assert.equal((w.auth.createGrant(base, false) as any).reason, "human_step_up_required");
  assert.equal((w.auth.createGrant({ ...base, resources: ["*"] }, true) as any).reason, "resources_must_be_explicit");
  assert.equal((w.auth.createGrant({ ...base, expiresAtMs: w.clock.nowMs() + 90 * 86_400_000 }, true) as any).reason, "grant_lifetime_invalid");
  assert.equal((w.auth.createGrant({ ...base, tenantId: "org_other" }, true) as any).reason, "tenant_mismatch");
});

test("L agent: token exchange cannot widen scope, swap agent/user, or re-delegate to a sub-agent", () => {
  const w = world();
  assert.equal((w.auth.exchange({ grantId: "grt_1", subject: "uvu_1", agentId: "agt_1", scopes: ["project:db:write"], audience: AUD }) as any).reason, "scope_exceeds_grant");
  assert.equal((w.auth.exchange({ grantId: "grt_1", subject: "uvu_victim", agentId: "agt_1", scopes: ["project:db:read"], audience: AUD }) as any).reason, "grant_mismatch");
  assert.equal((w.auth.exchange({ grantId: "grt_1", subject: "uvu_1", agentId: "agt_1", subjectTokenAct: { sub: "agt_0" }, scopes: ["project:db:read"], audience: AUD }) as any).reason, "redelegation_not_allowed");
});

test("L agent: confused deputy: a txn-token approved for one action cannot carry another (prompt-injected) action", () => {
  const w = world();
  const req = w.request(w.tokenFor());
  const injected = { ...ACTION, table: "users", limit: 100000 };
  assert.equal((verifyAgentRequest(req, { ...w.expect, action: injected }, w.deps()) as any).reason, "action_not_the_approved_action");
});

test("L agent: stolen tokens without the agent key, a foreign key, or a tampered body are refused", () => {
  const w = world();
  const thief = generateKeyPairSync("ed25519");
  assert.equal((verifyAgentRequest(w.request(w.tokenFor(), thief), w.expect, w.deps()) as any).reason, "signature_key_not_bound");
  const req = w.request(w.tokenFor());
  assert.equal((verifyAgentRequest({ ...req, body: JSON.stringify({ ...ACTION, limit: 9999 }) }, w.expect, w.deps()) as any).reason, "content_digest_mismatch");
  const noSig = { ...req, headers: { ...req.headers } } as AgentHttpRequest;
  delete noSig.headers.signature;
  assert.equal((verifyAgentRequest(noSig, w.expect, w.deps()) as any).reason, "signature_missing");
  const partial = w.request(w.tokenFor(), w.agentKey, JSON.stringify(ACTION), { components: ["@method", "txn-token"] });
  assert.equal((verifyAgentRequest(partial, w.expect, w.deps()) as any).reason, "signature_components_incomplete");
  const retarget = { ...w.request(w.tokenFor()), url: `${AUD}/db/drop` };
  assert.equal((verifyAgentRequest(retarget, w.expect, w.deps()) as any).reason, "signature_invalid");
});

test("L agent: expiry, wrong audience, wrong tenant, txn-token replay with a fresh signature: all refused", () => {
  const w = world();
  const t = w.tokenFor();
  assert.equal((verifyAgentRequest(w.request(t), { ...w.expect, audience: "https://other-service.example" }, w.deps()) as any).reason, "audience_mismatch");
  assert.equal((verifyAgentRequest(w.request(t), { ...w.expect, tenantId: "org_2" }, w.deps()) as any).reason, "tenant_mismatch");
  assert.equal(verifyAgentRequest(w.request(t), w.expect, w.deps()).ok, true);
  assert.equal((verifyAgentRequest(w.request(t), w.expect, w.deps()) as any).reason, "txn_token_replayed");
  const late = w.tokenFor();
  w.clock.advance(61_000);
  assert.equal((verifyAgentRequest(w.request(late), w.expect, w.deps()) as any).reason, "txn_token_expired_or_too_long");
});

test("L agent: revoking the grant or suspending the agent stops in-flight tokens at once", () => {
  const w = world();
  const t1 = w.tokenFor(), t2 = w.tokenFor();
  w.grants.get("grt_1")!.revoked = true;
  assert.equal((verifyAgentRequest(w.request(t1), w.expect, w.deps()) as any).reason, "grant_invalid");
  w.grants.get("grt_1")!.revoked = false;
  w.agents.get("agt_1")!.status = "SUSPENDED";
  assert.equal((verifyAgentRequest(w.request(t2), w.expect, w.deps()) as any).reason, "agent_not_active");
});

test("L agent: forged txn-token (own issuer key) and nested actor chains are refused", () => {
  const w = world();
  const fake = new AgentAuthority(ISS, w.agents, w.grants, w.clock);
  w.grants.forEach((g) => fake["grants"].set(g.grantId, g));
  const ex = fake.exchange({ grantId: "grt_1", subject: "uvu_1", agentId: "agt_1", scopes: ["project:db:read"], audience: AUD }) as { token: string };
  const forged = (fake.issueTxnToken(ex.token, { audience: AUD, scope: "project:db:read", action: ACTION }) as { txnToken: string }).txnToken;
  assert.equal((verifyAgentRequest(w.request(forged), w.expect, w.deps()) as any).reason, "txn_token_invalid");
  assert.equal((verifyAgentRequest(w.request("not.a.token"), w.expect, w.deps()) as any).reason, "txn_token_invalid");
});

test("L agent: effect check (OverReach): a permitted call that touched a resource outside the grant is flagged", () => {
  const w = world();
  const g = w.grants.get("grt_1")!;
  assert.equal(checkEffect(g, ["prj_1"]).ok, true);
  assert.deepEqual(checkEffect(g, ["prj_1", "prj_9"]), { ok: false, reason: "over_reach:prj_9" });
});

// ---------------- Integration profile onto UV Auth tokens ----------------
import { relyingPartyDecision, isHumanToken, grantCreationAllowed, UV_ISSUER, type UvAccessTokenClaims } from "../../src/agents/uvAuthProfile.ts";

const T0 = 1_800_000_000;
const human = (o: Partial<UvAccessTokenClaims> = {}): UvAccessTokenClaims => ({ sub: "uvu_1", aud: ["CLOUD"], scope: "cloud.database.read cloud.functions.deploy", iss: UV_ISSUER, iat: T0, exp: T0 + 300, jti: "j1", acr: "aal2", amr: ["pwd", "hwk"], auth_time: T0, ...o });
const agentTok = (o: Partial<UvAccessTokenClaims> = {}): UvAccessTokenClaims => ({ ...human(), acr: undefined, amr: undefined, auth_time: undefined, act: { sub: "mak_agent1" }, cnf: { jkt: "JKT1" }, grant: "grt_1", org: "org_1", exp: T0 + 600, ...o });
const liveOk = () => ({ active: true, org: "org_1", agent: "mak_agent1", scopes: ["cloud.database.read", "cloud.functions.deploy"] });
const rp = (c: UvAccessTokenClaims, level: "READ" | "CHANGE", scope = "cloud.database.read", proofJkt: string | null = "JKT1", live = liveOk) =>
  relyingPartyDecision(c, { level, scope, audience: "CLOUD" }, { nowS: T0 + 10, proofJkt, liveGrant: () => live(), humanStepUpOk: (x) => x.acr === "aal2" });

test("L agent: UV Auth profile: sub stays the person, act names the agent; a sender-constrained agent READ is accepted", () => {
  const r = rp(agentTok(), "READ");
  assert.deepEqual(r, { ok: true, principal: { kind: "AGENT", sub: "uvu_1", agent: "mak_agent1", grant: "grt_1", org: "org_1", jkt: "JKT1" } });
});

test("L agent: UV Auth profile: an agent token never passes a human step-up, even if smuggled acr=aal2/amr=hwk; CHANGE goes to the approval gate", () => {
  assert.deepEqual(rp(agentTok({ acr: "aal2", amr: ["hwk"], auth_time: T0 + 9 }), "CHANGE", "cloud.functions.deploy"), { ok: false, status: 403, error: "APPROVAL_REQUIRED" });
  assert.equal(isHumanToken(agentTok({ acr: "aal2" })), false);
  assert.equal(isHumanToken(human()), true);
});

test("L agent: UV Auth profile: stolen bearer agent token (no or wrong proof of possession) is useless", () => {
  assert.equal((rp(agentTok(), "READ", "cloud.database.read", null) as any).error, "PROOF_OF_POSSESSION_FAILED");
  assert.equal((rp(agentTok(), "READ", "cloud.database.read", "JKT_THIEF") as any).error, "PROOF_OF_POSSESSION_FAILED");
  assert.equal((rp(agentTok({ cnf: undefined }), "READ") as any).error, "AGENT_TOKEN_NOT_SENDER_CONSTRAINED");
});

test("L agent: UV Auth profile: revoked grant, other org, re-delegation, too-long token, agent fields on a 'human' token: all refused", () => {
  assert.equal((rp(agentTok(), "READ", "cloud.database.read", "JKT1", () => ({ ...liveOk(), active: false })) as any).error, "GRANT_REVOKED");
  assert.equal((rp(agentTok({ org: "org_2" }), "READ") as any).error, "GRANT_MISMATCH");
  assert.equal((rp(agentTok({ act: { sub: "mak_agent1", act: { sub: "mak_parent" } } }), "READ") as any).error, "DELEGATION_CHAIN_NOT_ALLOWED");
  assert.equal((rp(agentTok({ exp: T0 + 86_400 }), "READ") as any).error, "AGENT_TOKEN_TOO_LONG");
  assert.equal((rp(human({ cnf: { jkt: "JKT1" } }), "READ") as any).error, "TOKEN_INVALID");
});

test("L agent: UV Auth profile: money/wallet/billing-payment scopes are refused for any token with an actor", () => {
  for (const scope of ["wallet.send", "billing.payment.method", "pay.refund", "payouts.create", "treasury.move", "auth.factor.add"]) {
    assert.equal((relyingPartyDecision(agentTok({ scope }), { level: "READ", scope, audience: "CLOUD" }, { nowS: T0, proofJkt: "JKT1", liveGrant: liveOk, humanStepUpOk: () => true }) as any).error, "NOT_DELEGABLE", scope);
  }
});

test("L agent: UV Auth profile (A2 G1/G2): consent, key minting and approval decisions need the person's fresh passkey/TOTP step-up", () => {
  assert.deepEqual(grantCreationAllowed({ acr: "aal1", amr: ["pwd"], authTimeS: T0, isAgent: false }, T0 + 10), { ok: false, error: "MFA_REQUIRED" });
  assert.deepEqual(grantCreationAllowed({ acr: "aal2", amr: ["pwd", "otp", "rcv"], authTimeS: T0, isAgent: false }, T0 + 10), { ok: false, error: "STEP_UP_REQUIRED" });
  assert.deepEqual(grantCreationAllowed({ acr: "aal2", amr: ["pwd", "hwk"], authTimeS: T0, isAgent: false }, T0 + 400), { ok: false, error: "STEP_UP_REQUIRED" });
  assert.deepEqual(grantCreationAllowed({ acr: "aal2", amr: ["pwd", "hwk"], authTimeS: T0, isAgent: true }, T0 + 10), { ok: false, error: "AGENTS_CANNOT_GRANT" });
  assert.deepEqual(grantCreationAllowed({ acr: "aal2", amr: ["pwd", "hwk"], authTimeS: T0, isAgent: false }, T0 + 10), { ok: true });
});

test("L phase 1: an external (third-party) or unlabelled agent cannot receive a grant (project decision 2026-12-11)", async () => {
  const { AgentAuthority, EXTERNAL_AGENTS_ALLOWED_PHASE1 } = await import("../../src/agents/agentIdentity.ts");
  const { generateKeyPairSync } = await import("node:crypto");
  const { ManualClock } = await import("../../src/common.ts");
  assert.equal(EXTERNAL_AGENTS_ALLOWED_PHASE1, false);
  const clock = new ManualClock();
  const k = generateKeyPairSync("ed25519");
  for (const origin of ["EXTERNAL", undefined] as const) {
    const agents = new Map([["agt_x", { agentId: "agt_x", tenantId: "org_1", ownerPrincipal: "uvu_1", publicKey: k.publicKey, status: "ACTIVE" as const, origin }]]);
    const auth = new AgentAuthority("https://auth.unitedvaluta.com", agents as any, new Map(), clock);
    const res = auth.createGrant({ grantId: "g_x", agentId: "agt_x", tenantId: "org_1", subject: "uvu_1", scopes: ["files.read"], resources: ["file_1"], expiresAtMs: clock.nowMs() + 86_400_000 } as any, true);
    assert.deepEqual(res, { ok: false, reason: "external_agents_not_allowed_phase1" }, String(origin));
  }
});
