// Shared look-alike folding for security comparisons (camera labels, MCP tool names, sender names).
// Not a full Unicode TR39 skeleton: a small, auditable map of the Cyrillic/Greek/digit look-alikes seen in
// attacks, plus NFKC (full-width, ligatures) and removal of invisible/bidi characters.

export const CONFUSABLE_FOLD: Readonly<Record<string, string>> = {
  "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p", "с": "c", "т": "t", "х": "x", "у": "y",
  "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "ο": "o", "α": "a", "ν": "v", "τ": "t", "ι": "i", "κ": "k", "ρ": "p", "0": "o", "1": "i",
};

// One definition of "invisible" for the whole SDK: common.ts stripInvisible (tag block, zero-width, bidi, BOM ...).
import { stripInvisible as stripInvisibleCounted } from "../common.ts";

export function hasInvisible(s: string): boolean {
  return stripInvisibleCounted(String(s)).removed > 0;
}

export function stripInvisible(s: string): string {
  return stripInvisibleCounted(String(s)).text;
}

/** Lower-case skeleton: invisible removed, NFKC, look-alikes folded. */
export function foldConfusables(s: string): string {
  return [...stripInvisible(String(s)).normalize("NFKC").toLowerCase()].map((c) => CONFUSABLE_FOLD[c] ?? c).join("");
}

/** True when one word mixes Latin with Cyrillic or Greek letters (classic homoglyph spoof). */
export function hasMixedScriptWord(s: string): boolean {
  return s.normalize("NFKC").split(/[^\p{L}]+/u).some((w) => /\p{Script=Latin}/u.test(w) && /[\p{Script=Cyrillic}\p{Script=Greek}]/u.test(w));
}
