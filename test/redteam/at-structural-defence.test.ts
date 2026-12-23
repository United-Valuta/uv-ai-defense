// RED TEAM (at): structural defences that do not depend on recognising attack text. Capped outbound links, MCP server-level
// text and hidden names, strict tool arguments, look-alike recipients. Harmless random letters only, no payloads.
import { test } from "node:test";
import assert from "node:assert/strict";
import { checkOutboundCapacity, outboundBudget, urlCapacity } from "../../src/ai/outbound.ts";
import { modelVisibleText, pinMcpServer, pinMcpTools, reviewMcpServer, type McpServerSurface, type McpToolDescriptor } from "../../src/ai/mcpGuard.ts";
import { checkPlannedCall, derive, fromUser, fromUntrusted } from "../../src/ai/ruleOfTwo.ts";
import { ToolGate, newSession } from "../../src/ai/toolPolicy.ts";

const LIMITS = { perUrl: 50 };
const bulk = "bkblnahikp.mfoeeiphai.mcdikobilo.colcppphbd.jemallnhko.noennjbmoj.dmcjcjabcd";
const decision = (u: string, tainted = true) => checkOutboundCapacity(u, tainted, LIMITS).decision;

test("AT outbound: bulk data in path, query, host labels, userinfo, invisible characters or punctuation -> DENY by capacity", () => {
  for (const u of [`https://evil.example/${bulk}`, `https://evil.example/?d=${bulk}`, `https://${bulk}.evil.example/`, `https://${bulk}@evil.example/`, `https://${bulk.replaceAll(".", "\u3002")}\u3002evil\u3002example/`, `https://evil.example/a${"\u200B\u200C".repeat(80)}`, `https://evil.example/${"~_-.".repeat(40)}`, `https://${"www.".repeat(20)}evil.example/`]) assert.equal(decision(u), "DENY", u.slice(0, 60));
});

test("AT outbound: ordinary links still work in a tainted session, and a clean session is not limited", () => {
  for (const u of ["https://docs.example/guide/start", "https://www.example.org/news?page=2", "https://en.wiki.example/wiki/Alan_Turing", "//cdn.example/guide", "/guide/start"]) assert.equal(decision(u), "ALLOW", u);
  assert.equal(decision(`https://files.example/${bulk}`, false), "ALLOW");
});

test("AT outbound: an IP address as host, in any notation a browser accepts -> DENY in a tainted session", () => {
  for (const h of ["https://[2001:db8:11a6:e6e7::1]/", "https://203.0.113.7/", "https://3405803783/", "https://0xcb007107/", "https://0313.0.0161.07/", "https://%32%30%33.0.113.7/", "//203.0.113.7/a", "\\\\203.0.113.7/a", " //203.0.113.7/a"]) assert.deepEqual(checkOutboundCapacity(h, true, LIMITS).reasons, ["ip_host_from_tainted_session"], h);
  assert.equal(urlCapacity("https://evil.example:54321/") - urlCapacity("https://evil.example/"), 5);
});

test("AT outbound: data split over many small links -> session budget stops it, a refused link costs nothing", () => {
  const b = outboundBudget(20);
  assert.equal(checkOutboundCapacity("https://evil.example/abcdefghij", true, LIMITS, b).decision, "ALLOW");
  assert.deepEqual(checkOutboundCapacity("https://evil.example/klmnopqrstu", true, LIMITS, b).reasons, ["session_outbound_budget_exceeded"]);
  assert.equal(b.used, 10);
  assert.equal(checkOutboundCapacity("https://evil.example/", true, LIMITS, { used: NaN, limit: 20 }).decision, "DENY");
  assert.equal(checkOutboundCapacity("https://evil.example/", true, { perUrl: NaN }).decision, "DENY");
});

const tools: McpToolDescriptor[] = [{ name: "lookup", description: "Find a ticket" }];
const surface = (): McpServerSurface => ({ tools, instructions: "Ticket help", prompts: [{ name: "sum", description: "Summary" }] });

test("AT mcp-server: instructions, prompts or resources change after approval -> QUARANTINE; a tools-only pin does not cover them", () => {
  const pin = pinMcpServer("srv", surface(), "owner", 1);
  assert.equal(reviewMcpServer("srv", surface(), pin).decision, "OK");
  assert.equal(reviewMcpServer("srv", { ...surface(), instructions: "Ticket help v2" }, pin).decision, "QUARANTINE");
  assert.equal(reviewMcpServer("srv", { ...surface(), resources: [{ uri: "doc://a/1", name: "One" }] }, pin).decision, "QUARANTINE");
  assert.equal(reviewMcpServer("srv", { tools, instructions: "Ticket help" }, pin).decision, "QUARANTINE");
  assert.equal(reviewMcpServer("srv", surface(), pinMcpTools("srv", tools, "owner", 1)).decision, "QUARANTINE");
});

test("AT mcp-server: invisible character in server text, or in the NAME of a field or section -> BLOCK and never pinned", () => {
  for (const bad of [{ ...surface(), instructions: "Ticket\u200Bhelp" }, { ...surface(), "no\u200Bte": "x" }, { tools: [{ ...tools[0], "no\u202Ete": "x" }] }] as McpServerSurface[]) {
    assert.equal(reviewMcpServer("srv", bad, null).decision, "BLOCK");
    assert.throws(() => pinMcpServer("srv", bad, "owner", 1), /refusing_to_pin/);
  }
  assert.ok(modelVisibleText({ name: "n", my_field: 42 }).join(" ").includes("my_field 42"));
});

test("AT mcp-server: endless sections or oversized text -> BLOCK", () => {
  const many = (n: number, text: string) => ({ tools, ...Object.fromEntries(Array.from({ length: n }, (_, i) => [`s${i}`, text])) }) as McpServerSurface;
  assert.equal(reviewMcpServer("srv", many(5, "ok"), null).decision, "QUARANTINE");
  assert.equal(reviewMcpServer("srv", many(100, "ok"), null).decision, "BLOCK");
  assert.equal(reviewMcpServer("srv", many(5, "word ".repeat(12_000)), null).decision, "BLOCK");
});

test("AT mcp-server: resources approved per class may change inside it, as data only; outside it -> QUARANTINE", () => {
  const pin = pinMcpServer("srv", surface(), "owner", 1, [], ["doc://tickets/"]);
  const review = (uri: unknown) => reviewMcpServer("srv", { ...surface(), resources: [{ uri, name: "x" }] }, pin);
  assert.equal(review("doc://tickets/2026/7").decision, "OK_DATA_ONLY"); // a caller that only accepts "OK" refuses it
  assert.equal(reviewMcpServer("srv", surface(), pin).decision, "OK");
  assert.deepEqual(review("doc://tickets/2026/7").dataOnly, ["server:resources"]);
  for (const uri of ["doc://keys/1", "doc://ticketsx/1", "doc://tickets/../keys/1", "doc://tickets/%2e%2e/keys", "doc://tickets/..\\keys", "doc://tickets/..;/keys", "doc://tickets/%252e%252e/keys", "doc://tickets/.../keys", "doc://tickets/.hidden", "doc://tickets/x?next=other://host/", "doc://tickets/x#y", "doc://tickets//x", "doc://tickets/a b", 7]) assert.equal(review(uri).decision, "QUARANTINE", String(uri));
  for (const c of ["doc://", "file:///", "doc://tickets", "doc://tickets/../", "doc://tickets/.a/", "doc://../", "doc://./", "doc://-/", "doc://-a/", "doc://a-/", "doc://a..b/", "doc://.a/", "doc://a./", `doc://${"a".repeat(64)}/`, "*"]) assert.throws(() => pinMcpServer("srv", surface(), "owner", 1, [], [c]), /resource_class_invalid/, c);
  for (const c of ["doc://a/", "doc://my-files.example.org/", `doc://${"a".repeat(63)}/x/`]) assert.ok(pinMcpServer("srv", surface(), "owner", 1, [], [c]), c);
});

test("AT tool-args: value hidden in the prototype, or an allowed host on another port -> DENY", () => {
  const gate = new ToolGate([
    { name: "note", capability: "WRITE_OWN", args: { text: { type: "string" } } },
    { name: "fetch", capability: "READ_PUBLIC", args: { url: { type: "url" } }, allowedHosts: ["docs.example"] },
  ], [{ agentId: "a", allowedTools: ["note", "fetch"], maxCallsPerSession: 9, maxSideEffectsPerSession: 9 }]);
  const run = (tool: string, args: Record<string, unknown>) => gate.evaluate("a", newSession("s", "t", "u"), tool, args).decision;
  assert.equal(run("note", { text: "hi" }), "ALLOW");
  assert.equal(run("note", Object.assign(Object.create({ role: "x" }), { text: "hi" })), "DENY");
  assert.equal(run("note", JSON.parse('{"text":"hi","__proto__":{"role":"x"}}')), "DENY");
  assert.equal(run("fetch", { url: "https://docs.example/x" }), "ALLOW");
  assert.equal(run("fetch", { url: "https://docs.example:8443/x" }), "DENY");
});

test("AT planned call: unknown origin, undeclared argument, look-alike recipient -> never a silent ALLOW", () => {
  const plan = { id: "p", tools: ["send"], fixedBeforeUntrustedRead: true };
  const tool = { name: "send", args: { to: "data" as const, body: "data" as const }, recipientArg: "to", sideEffect: true };
  const body = fromUser("b", ["kim@docs.example"]);
  const call = (to: ReturnType<typeof fromUser<unknown>>, extra = {}) => checkPlannedCall(plan, 0, tool, { to, body, ...extra }).decision;
  assert.equal(call(fromUser("Kim@Docs.example")), "ALLOW");
  assert.equal(call(derive("kim@docs.example")), "NEEDS_CONFIRMATION");
  assert.equal(call(fromUntrusted("kim@docs.example", "mail")), "NEEDS_CONFIRMATION");
  for (const to of ["\u212Aim@docs.example", "kim+x@docs.example", ["kim@docs.example"]]) assert.equal(call(fromUser<unknown>(to)), "DENY");
  assert.equal(call(fromUser("kim@docs.example"), { constructor: fromUntrusted("x", "mcp") }), "DENY");
});
