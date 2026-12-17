// Agent identity mapped onto UNITED VALUTA AUTH tokens (integration profile; the Auth lane owns the code).
//
// Today (Auth @ 5afd667e, read-only):
//   - Human access tokens: JWT AccessTokenClaims { sub, aud[], scope, iss, iat, exp, jti, acr, amr, auth_time }.
//   - Agents: opaque uvat_ (10 min, from an OAuth grant, migration 0075) or uvak_ keys (<=90 days). Both resolve
//     server-side to Principal { kind: "AGENT", keyId, scopes } and the grant is re-read on every call
//     (revoking the grant ends every token). High-risk scopes need a person's single-use approval bound to the
//     exact method+path+body (approval-gate.ts). Both tokens are BEARER: whoever holds them can use them.
//
// This profile adds, without a second token system:
//   P1  Delegated JWT for relying parties that verify JWTs (Pay, Office, Mail ...): same AccessTokenClaims plus
//       act { sub: agent client/key id }, cnf { jkt }, grant, org. sub stays the PERSON (RFC 8693 §4.1).
//   P2  Human-only authority: a token WITH act never satisfies a human MFA/step-up check (tokenAuthorityRefusal),
//       even if the person's session behind the grant was aal2. Agents reach CHANGE only through the approval gate.
//   P3  Sender constraint: cnf.jkt binds the token to the agent's key; every call carries an RFC 9421 signature
//       (or DPoP, RFC 9449) by that key. A stolen uvat_/JWT alone is useless.
//   P4  Grant creation (consent, uvak_ minting) and approval decisions are CHANGE for the PERSON: aal2 + fresh step-up.
//   P5  Non-delegable scopes are refused at consent time and again at every relying party.
import { NON_DELEGABLE_SCOPES } from "./agentIdentity.ts";

/** Mirror of Auth's AccessTokenClaims (src/lib/auth-identity/access-token.ts) plus the agent extension. */
export interface UvAccessTokenClaims {
  sub: string;
  aud: string[];
  scope: string;
  iss: string;
  iat: number;
  exp: number;
  jti: string;
  acr?: "aal1" | "aal2";
  amr?: string[];
  auth_time?: number;
  // ---- agent extension (absent on human tokens) ----
  act?: { sub: string; client_kind?: string; act?: unknown };
  cnf?: { jkt: string };
  grant?: string;
  org?: string;
}

export const UV_ISSUER = "https://auth.unitedvaluta.com";
export const MAX_AGENT_JWT_SECONDS = 600; // same as uvat_ (ACCESS_TOKEN_TTL_SECONDS)

export type RpDecision =
  | { ok: true; principal: { kind: "USER"; sub: string } | { kind: "AGENT"; sub: string; agent: string; grant: string; org: string; jkt: string } }
  | { ok: false; status: 401 | 403; error: string };

const deny = (status: 401 | 403, error: string): RpDecision => ({ ok: false, status, error });

/**
 * What a relying party decides AFTER signature/audience/expiry verification (verifyAccessToken).
 * level READ/CHANGE matches relying-party-authority.ts. `proof` is the result of checking the request
 * signature (RFC 9421 / DPoP) against cnf.jkt; `liveGrant` re-reads the grant (revocation).
 */
export function relyingPartyDecision(
  c: UvAccessTokenClaims,
  need: { level: "READ" | "CHANGE"; scope: string; audience: string },
  ctx: { nowS: number; proofJkt: string | null; liveGrant: (grantId: string) => { active: boolean; org: string; agent: string; scopes: string[] } | null; humanStepUpOk: (c: UvAccessTokenClaims) => boolean },
): RpDecision {
  if (!c || c.iss !== UV_ISSUER || !Array.isArray(c.aud) || !c.aud.includes(need.audience)) return deny(401, "TOKEN_INVALID");
  if (!String(c.scope ?? "").split(" ").includes(need.scope)) return deny(403, "SCOPE_MISSING");
  if (NON_DELEGABLE_SCOPES.some((re) => re.test(need.scope)) && c.act) return deny(403, "NOT_DELEGABLE");

  if (!c.act) {
    // Human token: the existing A2 rule (aal2 for READ of sensitive data, fresh strong step-up for CHANGE).
    if (c.cnf || c.grant) return deny(401, "TOKEN_INVALID"); // agent fields without an actor: malformed
    return ctx.humanStepUpOk(c) ? { ok: true, principal: { kind: "USER", sub: c.sub } } : deny(403, need.level === "CHANGE" ? "STEP_UP_REQUIRED" : "MFA_REQUIRED");
  }

  // Agent token.
  if (typeof c.act.sub !== "string" || !c.act.sub) return deny(401, "TOKEN_INVALID");
  if (c.act.act !== undefined) return deny(403, "DELEGATION_CHAIN_NOT_ALLOWED");
  if (c.exp - c.iat > MAX_AGENT_JWT_SECONDS) return deny(401, "AGENT_TOKEN_TOO_LONG");
  if (!c.cnf?.jkt) return deny(401, "AGENT_TOKEN_NOT_SENDER_CONSTRAINED");
  if (ctx.proofJkt !== c.cnf.jkt) return deny(401, "PROOF_OF_POSSESSION_FAILED");
  if (!c.grant || !c.org) return deny(401, "TOKEN_INVALID");
  const g = ctx.liveGrant(c.grant);
  if (!g || !g.active) return deny(401, "GRANT_REVOKED");
  if (g.org !== c.org || g.agent !== c.act.sub || !g.scopes.includes(need.scope)) return deny(403, "GRANT_MISMATCH");
  // P2: an agent never passes a HUMAN step-up check. CHANGE goes through the approval gate (separate, single use).
  if (need.level === "CHANGE") return deny(403, "APPROVAL_REQUIRED");
  return { ok: true, principal: { kind: "AGENT", sub: c.sub, agent: c.act.sub, grant: c.grant, org: c.org, jkt: c.cnf.jkt } };
}

/**
 * The A2 human check (relying-party-authority.ts tokenAuthorityRefusal) must refuse delegated tokens:
 * returns true only for a token without act. Wrap the existing check with this.
 */
export function isHumanToken(c: Pick<UvAccessTokenClaims, "act" | "cnf" | "grant">): boolean {
  return c.act === undefined && c.cnf === undefined && c.grant === undefined;
}

/** P4: creating a grant / minting a uvak_ key / deciding an approval needs the PERSON at CHANGE level. */
export function grantCreationAllowed(session: { acr?: string; amr?: string[]; authTimeS?: number; isAgent: boolean }, nowS: number, maxAgeS = 300): { ok: true } | { ok: false; error: string } {
  if (session.isAgent) return { ok: false, error: "AGENTS_CANNOT_GRANT" };
  if (session.acr !== "aal2") return { ok: false, error: "MFA_REQUIRED" };
  const last = session.amr?.[session.amr.length - 1];
  if (last !== "hwk" && last !== "otp") return { ok: false, error: "STEP_UP_REQUIRED" };
  if (!Number.isInteger(session.authTimeS) || nowS - (session.authTimeS as number) > maxAgeS || (session.authTimeS as number) > nowS + 5) return { ok: false, error: "STEP_UP_REQUIRED" };
  return { ok: true };
}
