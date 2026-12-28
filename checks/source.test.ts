// Lint rules as plain text searches, so they need no extra tool.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";

const ROOT = new URL("../", import.meta.url);
const TEXT = /\.(ts|mjs|js|json|jsonc|md|sql|html|css|svg|py)$/;

function files(dir = ""): string[] {
  return readdirSync(new URL(dir || ".", ROOT), { withFileTypes: true }).flatMap((e) => {
    if (e.name === "node_modules" || e.name === ".git" || e.name === ".wrangler") return [];
    if (e.isDirectory()) return files(`${dir}${e.name}/`);
    return e.isFile() && TEXT.test(e.name) ? [`${dir}${e.name}`] : [];
  });
}

/** Lines of `list` that match `re`, as file:line. */
function hits(list: string[], re: RegExp): string[] {
  return list.flatMap((f) =>
    readFileSync(new URL(f, ROOT), "utf8").split("\n").flatMap((line, i) => (re.test(line) ? [`${f}:${i + 1}`] : [])),
  );
}

const code = files("src/").filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts"));

test("no file contains invisible characters; write them as \\u escapes", async (t) => {
  const invisible = /[\u200B\u200C\u200E\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\u{E0000}-\u{E007F}]|(?<!\p{Extended_Pictographic}\uFE0F?)\u200D/u;
  for (const f of files()) await t.test(f, () => assert.deepEqual(hits([f], invisible), []));
});

test("tokens are never compared with === or !==, which leaks how much matched", () => {
  const secret = String.raw`(\bauth\b|\bauthorization\b["')]*|\w*(token|TOKEN|secret|SECRET)\b|\bowner\b|\x60Bearer [^\x60]*\x60)`;
  const compared = new RegExp(String.raw`${secret}\s*[!=]==?(?!=|\s*(undefined|null|""))|[!=]==?\s*(env\.)?${secret}`);
  for (const bad of ['auth === expected', 'if (token !== env.OWNER_TOKEN)', 'h.get("authorization") === x', 'a === `Bearer ${t}`']) assert.match(bad, compared);
  for (const fine of ['if (token !== undefined)', 'env.OWNER_TOKEN === undefined', 'token === ""', 'token == null']) assert.doesNotMatch(fine, compared);
  assert.deepEqual(hits(code, compared), []);
});
