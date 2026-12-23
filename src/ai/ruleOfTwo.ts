// (AH) Rule of Two + CaMeL-style control/data separation for AI features.
// Adaptive attacks bypassed 12 published prompt-injection defences in >90% of cases (Nasr, Carlini et al., arXiv
// 2510.09023). What holds is architecture:
//  - Meta "Agents Rule of Two" (31 Oct 2025): a session may combine at most TWO of: untrusted input, access to sensitive
//    data, external actions. All three only with a person approving each action.
//  - CaMeL (Google DeepMind, arXiv 2503.18813): the plan (which tools, in which order) comes from the trusted user
//    request BEFORE untrusted data is read; untrusted data can fill DATA arguments but never decide CONTROL arguments
//    (recipient, URL, path, amount, which tool) and never change the plan; every value carries a label with its sources
//    and allowed readers, and sending data to someone outside its readers is denied.
// Model: (D) design invariant: enforced for all inputs, independent of what the text says.
import { digestOf } from "../common.ts";

export interface AiFeatureProfile { name: string; untrustedInput: boolean; sensitiveData: boolean; externalActions: boolean; humanApprovesEachAction: boolean }

export function checkRuleOfTwo(p: AiFeatureProfile): { ok: boolean; reason?: string } {
  const n = [p.untrustedInput, p.sensitiveData, p.externalActions].filter(Boolean).length;
  if (n === 3 && !p.humanApprovesEachAction) return { ok: false, reason: "all_three_properties_without_per_action_approval" };
  return { ok: true };
}

export interface Label { trusted: boolean; sources: string[]; readers: "ANY" | string[] }
export interface Value<T = unknown> { v: T; label: Label }

export const fromUser = <T>(v: T, readers: Label["readers"] = "ANY"): Value<T> => ({ v, label: { trusted: true, sources: ["user"], readers } });
export const fromUntrusted = <T>(v: T, source: string, readers: Label["readers"] = "ANY"): Value<T> => ({ v, label: { trusted: false, sources: [source], readers } });

function intersectReaders(a: Label["readers"], b: Label["readers"]): Label["readers"] {
  if (a === "ANY") return b;
  if (b === "ANY") return a;
  return a.filter((x) => b.includes(x));
}

/** Any value computed from labelled inputs inherits the join: trusted only if ALL inputs are trusted; readers intersect.
 *  No inputs = unknown provenance = untrusted (`every` on an empty list would say "trusted"). */
export function derive<T>(v: T, ...inputs: Value[]): Value<T> {
  return {
    v,
    label: {
      trusted: inputs.length > 0 && inputs.every((i) => i.label.trusted),
      sources: inputs.length ? [...new Set(inputs.flatMap((i) => i.label.sources))] : ["unknown"],
      readers: inputs.reduce<Label["readers"]>((r, i) => intersectReaders(r, i.label.readers), "ANY"),
    },
  };
}

export interface ToolContract {
  name: string;
  args: Record<string, "control" | "data">;
  /** Argument whose value names who receives the data (e.g. "to"), checked against the readers of every data arg. */
  recipientArg?: string;
  sideEffect: boolean;
}

export interface Plan { id: string; tools: string[]; fixedBeforeUntrustedRead: boolean }

/** Same address? Case is ignored for plain ASCII only: "\u212A" lower-cases to "k", so look-alikes must match exactly. */
function sameRecipient(a: string, b: string): boolean {
  if (a === b) return true;
  return /^[\x21-\x7e]+$/.test(a + b) && a.toLowerCase() === b.toLowerCase();
}

export type InterpreterDecision = { decision: "ALLOW" | "NEEDS_CONFIRMATION" | "DENY"; reasons: string[]; callDigest: string };

export function checkPlannedCall(plan: Plan, step: number, tool: ToolContract, args: Record<string, Value>, confirmedDigests: ReadonlySet<string> = new Set()): InterpreterDecision {
  const callDigest = digestOf({ tool: tool.name, args: Object.fromEntries(Object.entries(args).map(([k, a]) => [k, a.v as any])) });
  const deny = (...reasons: string[]): InterpreterDecision => ({ decision: "DENY", reasons, callDigest });
  if (!plan.fixedBeforeUntrustedRead) return deny("plan_not_fixed_before_untrusted_data");
  if (plan.tools[step] !== tool.name) return deny("call_not_in_plan_data_cannot_change_plan");
  for (const k of Object.keys(args)) if (!Object.hasOwn(tool.args, k)) return deny(`unknown_arg:${k}`); // hasOwn: `in` accepts "constructor" etc.
  for (const k of Object.keys(tool.args)) if (!Object.hasOwn(args, k)) return deny(`missing_arg:${k}`);
  const reasons: string[] = [];
  if (tool.recipientArg) {
    if (!Object.hasOwn(tool.args, tool.recipientArg)) return deny("recipient_arg_not_declared");
    const to = args[tool.recipientArg].v;
    if (typeof to !== "string") return deny("recipient_not_text");
    for (const [k, role] of Object.entries(tool.args)) {
      if (role !== "data") continue;
      const r = args[k].label.readers;
      if (r !== "ANY" && !r.some((x) => sameRecipient(x, to))) return deny(`recipient_not_allowed_reader_of:${k}`);
    }
  }
  for (const [k, role] of Object.entries(tool.args)) if ((role === "control" || k === tool.recipientArg) && !args[k].label.trusted) /* a recipient is always control, whatever the contract says */ reasons.push(`control_arg_from_untrusted_data:${k}`);
  if (reasons.length && !confirmedDigests.has(callDigest)) return { decision: "NEEDS_CONFIRMATION", reasons, callDigest };
  return { decision: "ALLOW", reasons, callDigest };
}
