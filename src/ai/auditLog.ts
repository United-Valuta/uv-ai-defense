// Append-only, hash-chained, HMAC-sealed audit log for UV AI tool calls and gate decisions.
// Detects deletion, insertion, reordering and modification of entries (and truncation, when the
// verifier knows the expected head, e.g. from a periodically anchored checkpoint).
// A signer hook lets the UV-PQ lane attach hybrid PQ signatures (signToolCall, SPEC §7.4) without
// this package re-implementing post-quantum code.
import { canonicalJson, hmacSha256, safeEqual, sha256Hex, type Clock, systemClock } from "../common.ts";

export interface AuditEvent {
  tenantId: string;
  principalId: string;
  agentId: string;
  sessionId: string;
  tool: string;
  argsDigest?: string;
  decision: "ALLOW" | "NEEDS_APPROVAL" | "DENY" | "APPROVED" | "EXECUTED" | "FAILED" | "OUTPUT_FILTERED";
  reason: string;
  /** Never raw arguments or outputs: digests and short reason codes only (data minimisation: no raw personal data or secrets in logs). */
  meta?: Record<string, string | number | boolean>;
}

export interface AuditRecord extends AuditEvent {
  seq: number;
  atMs: number;
  prev: string;
  hash: string;
  mac: string;
  sig?: string;
}

export interface ExternalSigner {
  sign(hashHex: string): string;
}

export const GENESIS = "0".repeat(64);

export class AuditLog {
  readonly records: AuditRecord[] = [];
  private readonly key: Uint8Array;
  private readonly clock: Clock;
  private readonly signer?: ExternalSigner;
  constructor(key: Uint8Array, clock: Clock = systemClock, signer?: ExternalSigner) {
    if (key.length < 32) throw new RangeError("audit key must be >= 32 bytes");
    this.key = key;
    this.clock = clock;
    this.signer = signer;
  }

  append(ev: AuditEvent): AuditRecord {
    const prev = this.records.length ? this.records[this.records.length - 1].hash : GENESIS;
    const seq = this.records.length;
    const body = { ...ev, seq, atMs: this.clock.nowMs(), prev };
    const hash = sha256Hex(canonicalJson(body));
    const mac = hmacSha256(this.key, `uv.ai.audit.v1.${hash}`).toString("hex");
    const rec: AuditRecord = { ...body, hash, mac, sig: this.signer?.sign(hash) };
    this.records.push(Object.freeze(rec) as AuditRecord);
    return rec;
  }

  head(): { seq: number; hash: string } {
    const last = this.records[this.records.length - 1];
    return last ? { seq: last.seq, hash: last.hash } : { seq: -1, hash: GENESIS };
  }
}

export function verifyAuditChain(
  records: readonly AuditRecord[],
  key: Uint8Array,
  expectedHead?: { seq: number; hash: string },
): { ok: boolean; badIndex?: number; reason?: string } {
  let prev = GENESIS;
  for (let i = 0; i < records.length; i++) {
    const r = records[i];
    const { hash, mac, sig: _sig, ...body } = r;
    if (body.seq !== i) return { ok: false, badIndex: i, reason: "seq" };
    if (body.prev !== prev) return { ok: false, badIndex: i, reason: "prev_link" };
    if (i > 0 && body.atMs < records[i - 1].atMs) return { ok: false, badIndex: i, reason: "time_order" };
    const h = sha256Hex(canonicalJson(body));
    if (h !== hash) return { ok: false, badIndex: i, reason: "hash" };
    const m = hmacSha256(key, `uv.ai.audit.v1.${hash}`);
    if (!safeEqual(m, Buffer.from(mac, "hex"))) return { ok: false, badIndex: i, reason: "mac" };
    prev = hash;
  }
  if (expectedHead) {
    const last = records[records.length - 1];
    if (!last || last.seq !== expectedHead.seq || last.hash !== expectedHead.hash) return { ok: false, reason: "head_mismatch_truncation" };
  }
  return { ok: true };
}
