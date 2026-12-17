// DPoP SENDER CONSTRAINT (RFC 9449) for UV Auth access tokens (handoff gap G3).
// Threat: infostealers lift session/API tokens from disk and replay them elsewhere; MFA never prompts because
// the session already passed it (Okta threat intel, 2026: one public stealer dump of 5,871 machines held
// AI-service JWTs and live API keys). A sender-constrained token is useless without the private key, which
// stays in a non-exportable store (Secure Enclave / StrongBox / WebCrypto non-extractable).
// Server-side checks (RFC 9449 §4.3 + §7):
//   typ dpop+jwt; alg allowlist (EdDSA, ES256; never none/HS*); jwk is a PUBLIC key; signature valid;
//   htm = method; htu = target URI without query/fragment; iat fresh (window both ways); jti single-use;
//   ath = b64u(sha256(access token)); jkt(jwk) = token cnf.jkt; optional server nonce.
//   A token with cnf.jkt presented under the "Bearer" scheme is refused (downgrade, §7.1).
import { createHash, createPublicKey, sign, verify, type KeyObject } from "node:crypto";
import type { ReplayStore } from "./agentIdentity.ts";

export const DPOP_ALGS = ["EdDSA", "ES256"] as const;
export const DPOP_MAX_AGE_S = 60;
export const DPOP_MAX_SKEW_S = 5;

const b64u = (b: Buffer | string) => Buffer.from(b).toString("base64url");
const sha256 = (b: Buffer | string) => createHash("sha256").update(b).digest();

type Jwk = { kty: string; crv?: string; x?: string; y?: string; n?: string; e?: string; d?: string; [k: string]: unknown };

/** RFC 7638 thumbprint over the required members only, lexicographic order. */
export function jwkThumbprint(jwk: Jwk): string {
  const req = jwk.kty === "OKP" ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x }
    : jwk.kty === "EC" ? { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }
    : jwk.kty === "RSA" ? { e: jwk.e, kty: jwk.kty, n: jwk.n } : null;
  if (!req) throw new Error("unsupported_kty");
  return b64u(sha256(JSON.stringify(req)));
}

/** htu comparison form: scheme + lowercase host (+ non-default port) + path; query and fragment dropped. */
export function normaliseHtu(u: string): string | null {
  try {
    const x = new URL(u);
    if (x.protocol !== "https:" && x.protocol !== "http:") return null;
    return `${x.protocol}//${x.host.toLowerCase()}${x.pathname}`;
  } catch { return null; }
}

/** Client side (SDK): build a proof. The private key never leaves the caller. */
export function createDpopProof(key: { privateKey: KeyObject; publicKey: KeyObject }, req: { method: string; url: string; accessToken?: string; nonce?: string; jti: string; iatS: number }): string {
  const jwk = key.publicKey.export({ format: "jwk" }) as Jwk;
  const alg = jwk.kty === "OKP" ? "EdDSA" : "ES256";
  const header = { typ: "dpop+jwt", alg, jwk };
  const payload: Record<string, unknown> = { jti: req.jti, htm: req.method.toUpperCase(), htu: normaliseHtu(req.url), iat: req.iatS };
  if (req.accessToken) payload.ath = b64u(sha256(req.accessToken));
  if (req.nonce) payload.nonce = req.nonce;
  const input = `${b64u(JSON.stringify(header))}.${b64u(JSON.stringify(payload))}`;
  const sig = alg === "EdDSA" ? sign(null, Buffer.from(input), key.privateKey) : sign("sha256", Buffer.from(input), { key: key.privateKey, dsaEncoding: "ieee-p1363" });
  return `${input}.${b64u(sig)}`;
}

export interface DpopCheck {
  authorization: string | undefined; // full Authorization header value
  dpop: string | undefined;          // DPoP header value
  method: string;
  url: string;
  nowS: number;
  /** cnf.jkt from the (already verified) access token; undefined = token is not sender-constrained. */
  tokenJkt: string | undefined;
  /** Policy: every UV access token must be sender-constrained (bank-grade default). */
  requireSenderConstraint?: boolean;
  replay: ReplayStore;
  expectedNonce?: string;
}
export type DpopResult = { ok: true; jkt: string } | { ok: false; reason: string };

export function verifyDpop(c: DpopCheck): DpopResult {
  const requireSC = c.requireSenderConstraint ?? true;
  const m = /^(Bearer|DPoP) ([A-Za-z0-9._~+/-]+=*)$/.exec(c.authorization ?? "");
  if (!m) return { ok: false, reason: "authorization_malformed" };
  const [, scheme, token] = m;
  if (scheme === "Bearer") {
    if (c.tokenJkt) return { ok: false, reason: "dpop_token_presented_as_bearer" };
    return requireSC ? { ok: false, reason: "token_not_sender_constrained" } : { ok: true, jkt: "" };
  }
  if (!c.tokenJkt) return { ok: false, reason: "token_not_sender_constrained" };
  if (!c.dpop || c.dpop.includes(",")) return { ok: false, reason: "dpop_proof_missing_or_multiple" };
  const parts = c.dpop.split(".");
  if (parts.length !== 3) return { ok: false, reason: "dpop_proof_malformed" };
  let header: { typ?: string; alg?: string; jwk?: Jwk }; let p: { jti?: string; htm?: string; htu?: string; iat?: number; ath?: string; nonce?: string };
  try { header = JSON.parse(Buffer.from(parts[0], "base64url").toString()); p = JSON.parse(Buffer.from(parts[1], "base64url").toString()); }
  catch { return { ok: false, reason: "dpop_proof_malformed" }; }
  if (header.typ !== "dpop+jwt") return { ok: false, reason: "dpop_typ" };
  if (!header.alg || !(DPOP_ALGS as readonly string[]).includes(header.alg)) return { ok: false, reason: "dpop_alg_not_allowed" };
  const jwk = header.jwk;
  if (!jwk || typeof jwk !== "object") return { ok: false, reason: "dpop_jwk_missing" };
  if ("d" in jwk || "p" in jwk || "k" in jwk) return { ok: false, reason: "dpop_jwk_contains_private_key" };
  if ((header.alg === "EdDSA") !== (jwk.kty === "OKP" && jwk.crv === "Ed25519") || (header.alg === "ES256" && !(jwk.kty === "EC" && jwk.crv === "P-256")))
    return { ok: false, reason: "dpop_alg_key_mismatch" };
  let pub: KeyObject;
  try { pub = createPublicKey({ key: jwk as any, format: "jwk" }); } catch { return { ok: false, reason: "dpop_jwk_invalid" }; }
  const input = Buffer.from(`${parts[0]}.${parts[1]}`);
  const sig = Buffer.from(parts[2], "base64url");
  const good = header.alg === "EdDSA" ? verify(null, input, pub, sig) : verify("sha256", input, { key: pub, dsaEncoding: "ieee-p1363" }, sig);
  if (!good) return { ok: false, reason: "dpop_signature_invalid" };
  if (p.htm !== c.method.toUpperCase()) return { ok: false, reason: "dpop_htm_mismatch" };
  const want = normaliseHtu(c.url);
  if (!want || !p.htu || normaliseHtu(p.htu) !== want) return { ok: false, reason: "dpop_htu_mismatch" };
  if (typeof p.iat !== "number" || p.iat > c.nowS + DPOP_MAX_SKEW_S || c.nowS - p.iat > DPOP_MAX_AGE_S) return { ok: false, reason: "dpop_iat_out_of_window" };
  if (p.ath !== b64u(sha256(token))) return { ok: false, reason: "dpop_ath_mismatch" };
  if (c.expectedNonce !== undefined && p.nonce !== c.expectedNonce) return { ok: false, reason: "dpop_nonce_required" };
  const jkt = jwkThumbprint(jwk);
  if (jkt !== c.tokenJkt) return { ok: false, reason: "dpop_key_not_bound_to_token" };
  if (!p.jti || p.jti.length < 16) return { ok: false, reason: "dpop_jti_weak" };
  if (!c.replay.claim(`dpop:${jkt}:${p.jti}`, p.iat + DPOP_MAX_AGE_S + DPOP_MAX_SKEW_S)) return { ok: false, reason: "dpop_replay" };
  return { ok: true, jkt };
}
