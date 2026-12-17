// Shared primitives. node:crypto only; no third-party code on the security path.
import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/** Outcome vocabulary shared by every gate. NOT_CONFIGURED is never a pass. */
export type GateStatus = "PASS" | "FAIL" | "NOT_CONFIGURED";

export function sha256(data: Uint8Array | string): Buffer {
  return createHash("sha256").update(data).digest();
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function hmacSha256(key: Uint8Array | string, data: Uint8Array | string): Buffer {
  return createHmac("sha256", key).update(data).digest();
}

/** Constant-time equality for equal-length secrets; unequal lengths are simply unequal. */
export function safeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

export function randomToken(bytes = 32): string {
  return randomBytes(bytes).toString("base64url");
}

/**
 * Canonical JSON: sorted object keys, no whitespace, rejects values that have no
 * stable encoding (undefined, functions, NaN/Infinity, bigint is encoded as a decimal string tag).
 * Used wherever a digest must bind an action's exact parameters.
 */
export function canonicalJson(value: unknown): string {
  if (value === null) return "null";
  switch (typeof value) {
    case "string":
      return JSON.stringify(value);
    case "boolean":
      return value ? "true" : "false";
    case "number":
      if (!Number.isFinite(value)) throw new TypeError("canonicalJson: non-finite number");
      return JSON.stringify(value);
    case "bigint":
      return JSON.stringify(`bigint:${value.toString()}`);
    case "object": {
      if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
      const obj = value as Record<string, unknown>;
      const keys = Object.keys(obj).sort();
      const parts: string[] = [];
      for (const k of keys) {
        if (obj[k] === undefined) throw new TypeError(`canonicalJson: undefined at key ${k}`);
        parts.push(`${JSON.stringify(k)}:${canonicalJson(obj[k])}`);
      }
      return `{${parts.join(",")}}`;
    }
    default:
      throw new TypeError(`canonicalJson: unsupported type ${typeof value}`);
  }
}

export function digestOf(value: unknown): string {
  return sha256Hex(canonicalJson(value));
}

/** Injectable clock so tests (and red-team suites) can move time deterministically. */
export interface Clock {
  nowMs(): number;
}
export const systemClock: Clock = { nowMs: () => Date.now() };

export class ManualClock implements Clock {
  t: number;
  constructor(startMs = Date.UTC(2026, 11, 9, 12, 0, 0)) {
    this.t = startMs;
  }
  nowMs(): number {
    return this.t;
  }
  advance(ms: number): void {
    this.t += ms;
  }
}

/**
 * Single-use challenge store. A challenge is bound to a subject and a purpose; it can be
 * consumed exactly once, before expiry. Replays, cross-subject and cross-purpose use fail.
 * The in-memory implementation is for one process; production needs a shared store with an
 * atomic "consume" (e.g. DELETE ... RETURNING) — the interface is the contract.
 */
export interface ChallengeStore {
  issue(subject: string, purpose: string, ttlMs: number): string;
  consume(challenge: string, subject: string, purpose: string): GateStatus;
}

export class MemoryChallengeStore implements ChallengeStore {
  private readonly items = new Map<string, { subject: string; purpose: string; exp: number }>();
  private readonly clock: Clock;
  constructor(clock: Clock = systemClock) {
    this.clock = clock;
  }
  issue(subject: string, purpose: string, ttlMs: number): string {
    if (ttlMs <= 0 || ttlMs > 10 * 60_000) throw new RangeError("challenge ttl must be in (0, 10min]");
    const c = randomToken(32);
    this.items.set(c, { subject, purpose, exp: this.clock.nowMs() + ttlMs });
    return c;
  }
  consume(challenge: string, subject: string, purpose: string): GateStatus {
    const item = this.items.get(challenge);
    // Delete first: a failed attempt also burns the challenge (no oracle, no retry on same nonce).
    this.items.delete(challenge);
    if (!item) return "FAIL";
    if (item.subject !== subject || item.purpose !== purpose) return "FAIL";
    if (this.clock.nowMs() > item.exp) return "FAIL";
    return "PASS";
  }
}

/** Remove characters that are invisible to a human reviewer but readable by a model or parser. */
export function stripInvisible(s: string): { text: string; removed: number } {
  let removed = 0;
  // Unicode TAG block (U+E0000–U+E007F) is used for "ASCII smuggling" into LLMs.
  // Bidi controls and zero-width chars hide or reorder text for humans.
  const out = s.replace(
    /[\u{E0000}-\u{E007F}​-‏‪-‮⁠-⁤⁦-⁩﻿­᠎]/gu,
    () => {
      removed++;
      return "";
    },
  );
  return { text: out, removed };
}
