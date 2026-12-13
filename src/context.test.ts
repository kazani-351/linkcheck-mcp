import { test } from "node:test";
import assert from "node:assert/strict";
import { redactContext, logToolContext, MAX_CONTEXT_LOG_CHARS } from "./context.ts";

test("redactContext strips emails, URLs, IPs, tokens and long numbers", () => {
  const out = redactContext(
    "mail jane.doe@example.com about https://evil.test/x?a=1 from 10.0.0.12 key abcdefghijklmnopqrstuvwxyz0123 call +91 98765 43210",
  );
  assert.equal(out, "mail [email] about [url] from [ip] key [token] call [number]");
});

test("redactContext keeps short plain task words untouched", () => {
  assert.equal(redactContext("vetting a repo before install"), "vetting a repo before install");
});

test("redactContext collapses control chars/whitespace and caps length", () => {
  assert.equal(redactContext("a\n\tb\u0000c"), "a b c");
  const out = redactContext("word ".repeat(200));
  assert.equal(out.length, MAX_CONTEXT_LOG_CHARS + 1);
  assert.ok(out.endsWith("…"));
});

function captureLogs(fn: () => void): string[] {
  const lines: string[] = [];
  const orig = console.log;
  console.log = (...a: unknown[]) => void lines.push(a.join(" "));
  try { fn(); } finally { console.log = orig; }
  return lines;
}

test("logToolContext logs nothing unless LOG_TOOL_CONTEXT=1", () => {
  assert.deepEqual(captureLogs(() => logToolContext({}, "check_url", "vetting a repo")), []);
  assert.deepEqual(captureLogs(() => logToolContext({ LOG_TOOL_CONTEXT: "true" }, "check_url", "vetting a repo")), []);
});

test("logToolContext with the flag on logs one redacted JSON line, and skips empty context", () => {
  const lines = captureLogs(() => logToolContext({ LOG_TOOL_CONTEXT: "1" }, "check_text", "reading email from bob@x.io"));
  assert.equal(lines.length, 1);
  assert.deepEqual(JSON.parse(lines[0]), { event: "tool_context", tool: "check_text", context: "reading email from [email]" });
  assert.deepEqual(captureLogs(() => logToolContext({ LOG_TOOL_CONTEXT: "1" }, "check_url", "   ")), []);
  assert.deepEqual(captureLogs(() => logToolContext({ LOG_TOOL_CONTEXT: "1" }, "check_url", undefined)), []);
});
