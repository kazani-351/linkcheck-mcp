// The deploy guard, tried on throwaway repositories in the system temp folder.
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

const GUARD = fileURLToPath(new URL("./predeploy.mjs", import.meta.url));
const CONFIG = readFileSync(new URL("../wrangler.jsonc", import.meta.url), "utf8");
const PRODUCTION = `"database_id": "${readFileSync(GUARD, "utf8").match(/PRODUCTION = "([^"]+)"/)![1]}"`;
const root = mkdtempSync(join(tmpdir(), "predeploy-"));
const [remote, repo] = [join(root, "remote.git"), join(root, "repo")];
const git = (...args: string[]) =>
  execFileSync("git", ["-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", ...args], { cwd: repo, stdio: "pipe" });
const commit = (text: string) => {
  writeFileSync(join(repo, "f"), text);
  git("add", "f");
  git("commit", "-qm", text);
};
const deploy = (command = "deploy") => spawnSync("node", [GUARD], { cwd: repo, encoding: "utf8", env: { ...process.env, WRANGLER_COMMAND: command } });
// The exit code is what stops wrangler; the message is only for the reader.
const refused = (why: RegExp) => {
  const r = deploy();
  assert.equal(r.status, 1);
  assert.match(r.stderr, why);
};

// Someone hosting their own copy has replaced every database id, so none is ours.
const ownCopy = process.env.GITHUB_REPOSITORY !== "kazani-351/linkcheck-mcp" && !CONFIG.includes(PRODUCTION);

test("wrangler runs the guard, and the guard knows this project's database", (t) => {
  assert.match(CONFIG, /^\s*"build": \{ "command": "node checks\/predeploy\.mjs" \}/m);
  if (ownCopy) return t.skip("this is a self-hosted copy, with its own database");
  assert.ok(CONFIG.includes(PRODUCTION));
});

test("only a clean copy of GitHub's main can be deployed", async (t) => {
  execFileSync("git", ["init", "-q", "--bare", remote]);
  execFileSync("git", ["init", "-q", "-b", "main", repo]);
  git("remote", "add", "origin", remote);
  writeFileSync(join(repo, "wrangler.jsonc"), `{ ${PRODUCTION} }`);
  git("add", "wrangler.jsonc");
  commit("one");
  git("push", "-q", "origin", "main");

  await t.test("main, pushed: allowed", () => {
    const r = deploy();
    assert.equal(r.status, 0, r.stderr);
  });
  await t.test("uncommitted change: refused", () => {
    writeFileSync(join(repo, "f"), "edited");
    refused(/uncommitted/);
    assert.equal(deploy("dev").status, 0, "wrangler dev never replaces the live Worker, so it is always allowed");
    git("checkout", "-q", "f");
  });
  await t.test("a branch without main's newest fix: refused", () => {
    git("branch", "older");
    commit("a fix");
    git("push", "-q", "origin", "main");
    git("checkout", "-q", "older");
    refused(/main on GitHub is/);
    git("checkout", "-q", "main");
  });
  await t.test("main, not pushed yet: refused", () => {
    commit("local only");
    refused(/main on GitHub is/);
  });
  await t.test("GitHub unreachable: refused", () => {
    git("remote", "set-url", "origin", join(root, "nowhere"));
    refused(/could not compare/);
  });
  await t.test("someone else's copy, with its own database: allowed", () => {
    writeFileSync(join(repo, "wrangler.jsonc"), '{ "d1_databases": [{ "database_id": "their-own" }] }');
    const r = deploy();
    assert.equal(r.status, 0, r.stderr);
  });
});
