// Minimal strict DER reader: enough to walk an X.509 certificate to its extensions.

export class DerError extends Error {}

export interface DerNode {
  tag: number; // full identifier octet (class + constructed bit + number), low-tag-number form only
  start: number; // offset of identifier octet
  headerLen: number;
  len: number;
  bytes: Uint8Array; // whole buffer
}

export function content(n: DerNode): Uint8Array {
  return n.bytes.subarray(n.start + n.headerLen, n.start + n.headerLen + n.len);
}

export function readNode(bytes: Uint8Array, start: number, end = bytes.length): DerNode {
  if (start + 2 > end) throw new DerError("truncated header");
  const tag = bytes[start];
  if ((tag & 0x1f) === 0x1f) throw new DerError("high tag numbers not supported");
  let p = start + 1;
  let len = bytes[p++];
  if (len & 0x80) {
    const n = len & 0x7f;
    if (n === 0 || n > 4) throw new DerError("bad length form");
    if (p + n > end) throw new DerError("truncated length");
    len = 0;
    for (let i = 0; i < n; i++) len = len * 256 + bytes[p++];
    if (len < 0x80) throw new DerError("non-minimal length");
  }
  const headerLen = p - start;
  if (p + len > end) throw new DerError("truncated content");
  return { tag, start, headerLen, len, bytes };
}

export function children(n: DerNode, maxChildren = 512): DerNode[] {
  if ((n.tag & 0x20) === 0) throw new DerError("not constructed");
  const out: DerNode[] = [];
  let p = n.start + n.headerLen;
  const end = p + n.len;
  while (p < end) {
    const c = readNode(n.bytes, p, end);
    out.push(c);
    p = c.start + c.headerLen + c.len;
    if (out.length > maxChildren) throw new DerError("too many children");
  }
  return out;
}

export function decodeOid(b: Uint8Array): string {
  if (b.length === 0) throw new DerError("empty oid");
  const parts: number[] = [];
  const first = b[0];
  parts.push(first < 80 ? Math.floor(first / 40) : 2, first < 80 ? first % 40 : first - 80);
  let v = 0;
  for (let i = 1; i < b.length; i++) {
    v = v * 128 + (b[i] & 0x7f);
    if (v > Number.MAX_SAFE_INTEGER / 128) throw new DerError("oid arc too large");
    if (!(b[i] & 0x80)) {
      parts.push(v);
      v = 0;
    }
  }
  if (b[b.length - 1] & 0x80) throw new DerError("truncated oid");
  return parts.join(".");
}

/** Return the extnValue (inner bytes of the OCTET STRING) of an X.509 v3 extension, or undefined. */
export function findExtension(certDer: Uint8Array, oid: string): Uint8Array | undefined {
  const cert = readNode(certDer, 0);
  if (cert.start + cert.headerLen + cert.len !== certDer.length) throw new DerError("trailing bytes");
  if (cert.tag !== 0x30) throw new DerError("certificate not a SEQUENCE");
  // Found by fuzzing (2026-12-09): an empty SEQUENCE made `tbs` undefined -> TypeError.
  const [tbs] = children(cert);
  if (!tbs || tbs.tag !== 0x30) throw new DerError("tbsCertificate missing");
  for (const field of children(tbs)) {
    if (field.tag !== 0xa3) continue; // [3] EXPLICIT Extensions
    const [exts] = children(field);
    if (!exts || exts.tag !== 0x30) throw new DerError("extensions not a SEQUENCE");
    for (const ext of children(exts)) {
      if (ext.tag !== 0x30) throw new DerError("extension not a SEQUENCE");
      const parts = children(ext);
      if (parts.length < 2 || parts[0].tag !== 0x06) throw new DerError("bad extension");
      if (decodeOid(content(parts[0])) !== oid) continue;
      const value = parts[parts.length - 1];
      if (value.tag !== 0x04) throw new DerError("extnValue not OCTET STRING");
      return content(value);
    }
  }
  return undefined;
}
