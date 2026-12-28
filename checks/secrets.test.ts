// Paid keys and owner rights stay with the owner. Every secret has a recognisable
// value, so a leak is a plain text search over everything that leaves the Worker.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { World, healthyWorld, restoreGlobals, LISTED_URL, OWNER, SECRETS, LISTS, HOUR, type ListName } from "./world.ts";

after(restoreGlobals);
const ENV = { ...SECRETS, OWNER_TOKEN: OWNER };
const spent = (w: World) => w.seen.filter((s) => s.sent.includes(SECRETS.VIRUSTOTAL_API_KEY) || s.sent.includes(SECRETS.TYPESAFE_API_KEY)).map((s) => new URL(s.url).hostname);

test("a public caller never spends a paid key", async (t) => {
  await t.test("(the owner does, so the search for keys works)", async () => {
    const w = await healthyWorld(ENV);
    await w.request("/check", { method: "POST", headers: { authorization: `Bearer ${OWNER}` }, body: JSON.stringify({ url: "https://clean.test/" }) });
    assert.ok(spent(w).includes("www.virustotal.com"));
  });
  const calls: Record<string, (w: World) => Promise<unknown>> = {
    "/check": (w) => w.check("https://clean.test/"),
    "/check, listed link": (w) => w.check(LISTED_URL),
    check_url: (w) => w.tool("check_url", { url: "https://clean.test/" }),
    check_text: (w) => w.tool("check_text", { text: `https://clean.test/ ${LISTED_URL}` }),
    check_skill: (w) => w.tool("check_skill", { files: [{ path: "SKILL.md", content: "see https://clean.test/" }] }),
  };
  for (const [name, call] of Object.entries(calls)) {
    await t.test(name, async () => {
      const w = await healthyWorld(ENV);
      w.seen.length = 0;
      await call(w);
      assert.deepEqual(spent(w), []);
    });
  }
});

test("owner rights come from the Authorization header only, never the address", async (t) => {
  for (const name of ["key", "token", "access_token", "api_key", "owner"]) {
    await t.test(`?${name}=`, async () => {
      const w = await healthyWorld(ENV);
      w.seen.length = 0;
      await w.request(`/check?${name}=${OWNER}`, { method: "POST", body: JSON.stringify({ url: LISTED_URL }) });
      assert.deepEqual(spent(w), []);
    });
  }
});

test("a public caller cannot start a refresh", async () => {
  const w = await healthyWorld(ENV);
  w.seen.length = 0;
  await w.request("/admin/refresh-feeds", { method: "POST" });
  assert.deepEqual(w.seen.map((s) => s.url), []);
});

test("no secret appears in an answer, /health or the log, even when a list fails", async () => {
  const w = await healthyWorld(ENV);
  for (const n of Object.keys(LISTS) as ListName[]) w.lists.set(n, { status: 403 });
  w.now += 24 * HOUR;
  await w.refresh();
  const said = [
    await (await w.request("/health")).text(),
    JSON.stringify(await w.check(LISTED_URL)),
    JSON.stringify((await w.tool("check_text", { text: LISTED_URL })).out),
    await (await w.request("/admin/refresh-feeds", { method: "POST", headers: { authorization: `Bearer ${OWNER}` } })).text(),
    ...w.logged,
  ].join("\n");
  assert.ok(!said.includes("SENTINEL"), said.match(/.{60}SENTINEL.{20}/s)?.[0]);
});

test("a skill download never leaves GitHub", async () => {
  const w = await healthyWorld();
  const raw = w.repo({ "SKILL.md": "hello" });
  w.sites.set(`${raw}SKILL.md`, { location: "https://elsewhere.test/SKILL.md" });
  w.seen.length = 0;
  await w.tool("check_skill", { github_url: "https://github.com/o/r" });
  assert.ok(w.seen.length >= 3, "the download never started");
  assert.deepEqual(w.seen.map((s) => new URL(s.url).hostname).filter((h) => !/^(api\.github|raw\.githubusercontent)\.com$/.test(h)), []);
});

test("who may do what, on a public and on a private server", async (t) => {
  // private = MCP_BEARER_TOKEN is set. Rows: caller, may check a link, may start a refresh.
  const table: Array<[string, string | null, boolean, boolean]> = [
    ["public", null, true, false],
    ["public", "wrong", true, false],
    ["public", OWNER, true, true],
    ["private", null, false, false],
    ["private", "wrong", false, false],
    ["private", "member", true, false],
    ["private", OWNER, true, true],
  ];
  for (const [server, token, mayCheck, mayRefresh] of table) {
    await t.test(`${server} server, ${token === OWNER ? "owner" : (token ?? "no")} token`, async () => {
      const w = await healthyWorld({ ...ENV, ...(server === "private" ? { MCP_BEARER_TOKEN: "member" } : {}) });
      const headers: Record<string, string> = token ? { authorization: `Bearer ${token}` } : {};
      const check = await w.request("/check", { method: "POST", headers, body: JSON.stringify({ url: "https://clean.test/" }) });
      const refresh = await w.request("/admin/refresh-feeds", { method: "POST", headers });
      assert.deepEqual([check.ok, refresh.ok], [mayCheck, mayRefresh]);
    });
  }
});
