// Minimal, strict CBOR (RFC 8949) decoder for attestation objects. Hostile input is assumed:
// bounded depth, bounded lengths, definite lengths only, no tags, no floats, no trailing bytes.

export type CborValue =
  | number
  | bigint
  | string
  | Uint8Array
  | boolean
  | null
  | CborValue[]
  | Map<CborValue, CborValue>;

export class CborError extends Error {}

const MAX_DEPTH = 8;
const MAX_ITEMS = 4096;

export function decodeCbor(bytes: Uint8Array, maxLen = 64 * 1024): CborValue {
  if (bytes.length > maxLen) throw new CborError("input too large");
  const st = { pos: 0, items: 0 };
  const v = readItem(bytes, st, 0);
  if (st.pos !== bytes.length) throw new CborError("trailing bytes");
  return v;
}

function need(bytes: Uint8Array, st: { pos: number }, n: number): void {
  if (n < 0 || st.pos + n > bytes.length) throw new CborError("truncated");
}

function readArg(bytes: Uint8Array, st: { pos: number }, info: number): number | bigint {
  if (info < 24) return info;
  if (info === 24) {
    need(bytes, st, 1);
    return bytes[st.pos++];
  }
  if (info === 25) {
    need(bytes, st, 2);
    const v = (bytes[st.pos] << 8) | bytes[st.pos + 1];
    st.pos += 2;
    return v;
  }
  if (info === 26) {
    need(bytes, st, 4);
    const v = ((bytes[st.pos] << 24) >>> 0) + (bytes[st.pos + 1] << 16) + (bytes[st.pos + 2] << 8) + bytes[st.pos + 3];
    st.pos += 4;
    return v;
  }
  if (info === 27) {
    need(bytes, st, 8);
    let v = 0n;
    for (let i = 0; i < 8; i++) v = (v << 8n) | BigInt(bytes[st.pos + i]);
    st.pos += 8;
    return v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v;
  }
  throw new CborError("indefinite or reserved length not allowed");
}

function asLen(v: number | bigint): number {
  if (typeof v === "bigint") throw new CborError("length too large");
  return v;
}

function readItem(bytes: Uint8Array, st: { pos: number; items: number }, depth: number): CborValue {
  if (depth > MAX_DEPTH) throw new CborError("too deep");
  if (++st.items > MAX_ITEMS) throw new CborError("too many items");
  need(bytes, st, 1);
  const ib = bytes[st.pos++];
  const major = ib >> 5;
  const info = ib & 0x1f;
  switch (major) {
    case 0:
      return readArg(bytes, st, info);
    case 1: {
      const a = readArg(bytes, st, info);
      return typeof a === "bigint" ? -1n - a : -1 - a;
    }
    case 2: {
      const n = asLen(readArg(bytes, st, info));
      need(bytes, st, n);
      const out = bytes.slice(st.pos, st.pos + n);
      st.pos += n;
      return out;
    }
    case 3: {
      const n = asLen(readArg(bytes, st, info));
      need(bytes, st, n);
      const s = new TextDecoder("utf-8", { fatal: true }).decode(bytes.subarray(st.pos, st.pos + n));
      st.pos += n;
      return s;
    }
    case 4: {
      const n = asLen(readArg(bytes, st, info));
      if (n > MAX_ITEMS) throw new CborError("array too large");
      const arr: CborValue[] = [];
      for (let i = 0; i < n; i++) arr.push(readItem(bytes, st, depth + 1));
      return arr;
    }
    case 5: {
      const n = asLen(readArg(bytes, st, info));
      if (n > MAX_ITEMS) throw new CborError("map too large");
      const m = new Map<CborValue, CborValue>();
      for (let i = 0; i < n; i++) {
        const k = readItem(bytes, st, depth + 1);
        if (typeof k !== "string" && typeof k !== "number") throw new CborError("map key must be text or int");
        if (m.has(k)) throw new CborError("duplicate map key");
        m.set(k, readItem(bytes, st, depth + 1));
      }
      return m;
    }
    case 7:
      if (info === 20) return false;
      if (info === 21) return true;
      if (info === 22) return null;
      throw new CborError("unsupported simple/float value");
    default:
      throw new CborError("tags not allowed");
  }
}

export function mapGet(m: CborValue, key: string | number): CborValue | undefined {
  if (!(m instanceof Map)) throw new CborError("expected map");
  return m.get(key);
}

export function asBytes(v: CborValue | undefined, what: string): Uint8Array {
  if (!(v instanceof Uint8Array)) throw new CborError(`${what}: expected bytes`);
  return v;
}

// --- encoder (used to build attestation/assertion objects in tests and for round-trip fuzzing) ---
export function encodeCbor(v: CborValue): Uint8Array {
  const out: number[] = [];
  enc(v, out);
  return Uint8Array.from(out);
}

function head(major: number, n: number, out: number[]): void {
  if (n < 24) out.push((major << 5) | n);
  else if (n < 0x100) out.push((major << 5) | 24, n);
  else if (n < 0x10000) out.push((major << 5) | 25, n >> 8, n & 0xff);
  else out.push((major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff);
}

function enc(v: CborValue, out: number[]): void {
  if (v === null) out.push(0xf6);
  else if (v === true) out.push(0xf5);
  else if (v === false) out.push(0xf4);
  else if (typeof v === "number") {
    if (!Number.isInteger(v) || Math.abs(v) > 0xffffffff) throw new CborError("encoder: int32 only");
    if (v >= 0) head(0, v, out);
    else head(1, -1 - v, out);
  } else if (typeof v === "bigint") throw new CborError("encoder: bigint unsupported");
  else if (typeof v === "string") {
    const b = new TextEncoder().encode(v);
    head(3, b.length, out);
    for (const x of b) out.push(x);
  } else if (v instanceof Uint8Array) {
    head(2, v.length, out);
    for (const x of v) out.push(x);
  } else if (Array.isArray(v)) {
    head(4, v.length, out);
    for (const x of v) enc(x, out);
  } else {
    head(5, v.size, out);
    for (const [k, x] of v) {
      enc(k, out);
      enc(x, out);
    }
  }
}
