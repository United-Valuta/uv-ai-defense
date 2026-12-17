// AGENT PURCHASE MANDATES (AP2-style, defensive verifier). An AI agent buying on a user's behalf at a merchant.
// Risks named for agentic payments (CSA AP2 analysis; PCI SSC 2026 deck): mandate replay/expiry, constraint
// breach, merchant-content injection (price/fees changed after the user agreed), agent drift, token leakage.
// Model: the USER signs an Intent Mandate (passkey in production; Ed25519 here) with hard bounds; the MERCHANT
// signs a Cart Mandate that references the intent; UV verifies both server-side before any charge.
// Hard laws kept: wallet sends / DLE / DLD / payouts stay NON-delegable (agentIdentity); this covers merchant
// purchases only. Project decision 2026-12-11: agent purchases stay OFF and CANNOT be switched on at runtime
// (AGENT_PAYMENTS_ENABLED is a compile-time false; a policy flag passed by a caller is ignored). The bound checks
// stay implemented and tested (checkMandateBounds) so a future, separately authorised version starts reviewed.
import { createHash, sign, verify, type KeyObject } from "node:crypto";
import { canonicalJson } from "../common.ts";

export interface IntentMandate {
  v: 1; mandateId: string; userId: string; agentId: string; tenantId: string;
  merchants: string[];            // explicit allowlist, never "*"
  currency: string;               // ISO 4217
  maxTotalMinor: string;          // decimal string of integer minor units (no floats)
  maxUses: number;                // 1 = single purchase
  expiresAtS: number;
}
export interface CartItem { sku: string; unitPriceMinor: string; qty: number }
export interface CartMandate { v: 1; cartId: string; intentId: string; merchantId: string; currency: string; items: CartItem[]; feesMinor: string; totalMinor: string; expiresAtS: number }

export const MAX_INTENT_TTL_S = 7 * 86_400;
const domain = (kind: string, body: unknown) => Buffer.from(`uv.ap.${kind}.v1|${canonicalJson(body)}`);
export const signMandate = (kind: "intent" | "cart", body: unknown, key: KeyObject) => sign(null, domain(kind, body), key).toString("base64url");
const intOk = (s: string) => /^(0|[1-9]\d{0,17})$/.test(s);

export const AGENT_PAYMENTS_ENABLED = false as const;

export interface MandateStore { uses(mandateId: string): { count: number; spentMinor: bigint }; record(mandateId: string, cartId: string, amount: bigint): boolean /* false if cart already used */ }
export class MemoryMandateStore implements MandateStore {
  private readonly m = new Map<string, { count: number; spentMinor: bigint }>();
  private readonly carts = new Set<string>();
  uses(id: string) { return this.m.get(id) ?? { count: 0, spentMinor: 0n }; }
  record(id: string, cartId: string, amount: bigint) {
    if (this.carts.has(cartId)) return false;
    this.carts.add(cartId);
    const u = this.uses(id); this.m.set(id, { count: u.count + 1, spentMinor: u.spentMinor + amount });
    return true;
  }
}

export interface PurchaseCheck {
  policy: { agentPaymentsEnabled: boolean };
  intent: IntentMandate; intentSig: string; userKey: KeyObject;
  cart: CartMandate; cartSig: string; merchantKey: KeyObject;
  callingAgentId: string; callingTenantId: string; nowS: number; store: MandateStore;
}
export type PurchaseResult = { ok: true; chargeMinor: bigint; mandateDigest: string } | { ok: false; reason: string };

/** Public entry point: always refused while the project decision stands. */
export function verifyAgentPurchase(c: PurchaseCheck): PurchaseResult {
  if (!AGENT_PAYMENTS_ENABLED || !c.policy.agentPaymentsEnabled) return { ok: false, reason: "agent_payments_disabled" };
  return checkMandateBounds(c);
}

/** Mandate bound checks only (no charge authority). Kept for review and tests; not an authorisation path. */
export function checkMandateBounds(c: PurchaseCheck): PurchaseResult {
  const { intent: i, cart: k } = c;
  if (!verify(null, domain("intent", i), c.userKey, Buffer.from(c.intentSig, "base64url"))) return { ok: false, reason: "intent_signature_invalid" };
  if (!verify(null, domain("cart", k), c.merchantKey, Buffer.from(c.cartSig, "base64url"))) return { ok: false, reason: "cart_signature_invalid" };
  if (i.agentId !== c.callingAgentId || i.tenantId !== c.callingTenantId) return { ok: false, reason: "agent_or_tenant_not_bound" };
  if (i.merchants.length === 0 || i.merchants.includes("*")) return { ok: false, reason: "intent_merchant_wildcard" };
  if (i.expiresAtS <= c.nowS) return { ok: false, reason: "intent_expired" };
  if (i.expiresAtS - c.nowS > MAX_INTENT_TTL_S) return { ok: false, reason: "intent_ttl_too_long" };
  if (k.expiresAtS <= c.nowS) return { ok: false, reason: "cart_expired" };
  if (i.maxUses < 1 || i.maxUses > 10) return { ok: false, reason: "intent_max_uses_invalid" };
  if (k.intentId !== i.mandateId) return { ok: false, reason: "cart_not_for_this_intent" };
  if (!i.merchants.includes(k.merchantId)) return { ok: false, reason: "merchant_not_in_intent" };
  if (k.currency !== i.currency) return { ok: false, reason: "currency_mismatch" };
  if (![i.maxTotalMinor, k.totalMinor, k.feesMinor, ...k.items.map((x) => x.unitPriceMinor)].every(intOk) || k.items.some((x) => !Number.isInteger(x.qty) || x.qty < 1 || x.qty > 10_000))
    return { ok: false, reason: "amount_malformed" };
  const sum = k.items.reduce((a, x) => a + BigInt(x.unitPriceMinor) * BigInt(x.qty), 0n) + BigInt(k.feesMinor);
  if (sum !== BigInt(k.totalMinor)) return { ok: false, reason: "cart_total_does_not_add_up" };
  const used = c.store.uses(i.mandateId);
  if (used.count >= i.maxUses) return { ok: false, reason: "intent_exhausted" };
  if (used.spentMinor + sum > BigInt(i.maxTotalMinor)) return { ok: false, reason: "over_intent_limit" };
  if (!c.store.record(i.mandateId, k.cartId, sum)) return { ok: false, reason: "cart_replay" };
  const mandateDigest = createHash("sha256").update(domain("intent", i)).update(domain("cart", k)).digest("base64url");
  return { ok: true, chargeMinor: sum, mandateDigest };
}
