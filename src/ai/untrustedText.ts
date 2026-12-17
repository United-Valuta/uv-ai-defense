// One canonical decoding for untrusted bytes, shared by the guard and the model ("what you scan is
// what you consume"). Charset-induced smuggling (arXiv 2612.10582, 2026-12) exploits scanners and
// consumers that decode the same bytes differently (UTF-16 vs UTF-8, GBK, UTF-7, BOM tricks,
// lossy replacement). Defense: accept strict UTF-8 only, fail closed on anything else, strip
// invisible characters, NFC-normalise, and hand the SAME string to scanner and model. A folded
// NFKC copy is returned for scanning only, so compatibility look-alikes cannot dodge keyword guards.
import { stripInvisible } from "../common.ts";

export type DecodeResult =
  | { ok: true; text: string; scanText: string; removedInvisible: number }
  | { ok: false; reason: "charset_not_utf8" | "bom_not_utf8" | "invalid_utf8" | "nul_byte" | "utf7_marker" | "too_large" };

export const MAX_UNTRUSTED_BYTES = 1_000_000;
const ALLOWED_CHARSETS = new Set(["utf-8", "utf8", "us-ascii", "ascii"]);

export function decodeUntrusted(bytes: Uint8Array, declaredCharset?: string): DecodeResult {
  if (bytes.length > MAX_UNTRUSTED_BYTES) return { ok: false, reason: "too_large" };
  if (declaredCharset !== undefined && !ALLOWED_CHARSETS.has(declaredCharset.trim().toLowerCase().replace(/^"|"$/g, ""))) {
    return { ok: false, reason: "charset_not_utf8" };
  }
  // UTF-16/32 byte-order marks: the bytes mean something else to a UTF-16 consumer.
  if (bytes.length >= 2 && ((bytes[0] === 0xff && bytes[1] === 0xfe) || (bytes[0] === 0xfe && bytes[1] === 0xff))) {
    return { ok: false, reason: "bom_not_utf8" };
  }
  if (bytes.length >= 4 && bytes[0] === 0 && bytes[1] === 0 && bytes[2] === 0xfe && bytes[3] === 0xff) return { ok: false, reason: "bom_not_utf8" };
  // NUL bytes are the signature of UTF-16/32 text mislabelled as UTF-8.
  if (bytes.includes(0)) return { ok: false, reason: "nul_byte" };
  let decoded: string;
  try {
    decoded = new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes);
  } catch {
    return { ok: false, reason: "invalid_utf8" };
  }
  // UTF-7 shifted sequences (+ADw-script+AD4-) are inert in UTF-8 but live for a UTF-7 consumer.
  if (/\+A[DE][ws0-9A-Za-z]{1,8}-/.test(decoded)) return { ok: false, reason: "utf7_marker" };
  const stripped = stripInvisible(decoded);
  const text = stripped.text.normalize("NFC");
  return { ok: true, text, scanText: text.normalize("NFKC"), removedInvisible: stripped.removed };
}
