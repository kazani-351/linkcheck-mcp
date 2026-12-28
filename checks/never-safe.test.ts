// One rule, many ways to break it: a check that failed, was cut short, or was dodged
// is never SAFE. Every case runs the whole Worker against checks/world.ts.
import { test, after } from "node:test";
import assert from "node:assert/strict";
import { World, healthyWorld, restoreGlobals, listBody, inTagCharacters, LISTS, LISTED_URL, HOUR, OWNER, SECRETS, type ListName } from "./world.ts";
import { isPrivateHost } from "../src/resolver.ts";

after(restoreGlobals);
const names = Object.keys(LISTS) as ListName[];
const CLEAN = "https://clean.test/";

/** What each list is for: a link only that list can flag. Shorteners set a field, not the verdict. */
const caughtBy: Record<ListName, (w: World) => Promise<boolean>> = {
  urlhaus: async (w) => (await w.check(LISTED_URL)).verdict === "DANGEROUS",
  domains: async (w) => (await w.check(`https://a.${LISTS.domains.listed}/`)).verdict === "DANGEROUS",
  ips: async (w) => (await w.check(`https://${LISTS.ips.listed}/`)).verdict === "DANGEROUS",
  nrd: async (w) => (await w.check(`https://${LISTS.nrd.listed}/`)).verdict === "SUSPICIOUS",
  tlds: async (w) => (await w.check(`https://shop.${LISTS.tlds.listed}/`)).verdict === "SUSPICIOUS",
  shorteners: async (w) => (await w.check(`https://${LISTS.shorteners.listed}/`)).isShortener === true,
};

test("baseline: a clean link is SAFE and every list catches its own entry", async () => {
  const w = await healthyWorld();
  assert.equal((await w.check(CLEAN)).verdict, "SAFE");
  for (const n of names) assert.ok(await caughtBy[n](w), `${n} list does not catch its own entry`);
});

test("redirects that never reach an end are never SAFE", async (t) => {
  const cases: Record<string, (w: World) => void> = {
    "longer than the hop limit": (w) => {
      for (let i = 0; i < 40; i++) w.sites.set(i ? `https://clean.test/${i}` : CLEAN, { location: `https://clean.test/${i + 1}` });
    },
    "a loop": (w) => {
      w.sites.set(CLEAN, { location: "/b" });
      w.sites.set("https://clean.test/b", { location: "/" });
    },
    "the site is down": (w) => {
      w.sites.set(CLEAN, () => {
        throw new Error("connection reset");
      });
    },
    "a private address": (w) => void w.sites.set(CLEAN, { location: "https://localhost/" }),
    "not a web address": (w) => void w.sites.set(CLEAN, { location: "ftp://clean.test/" }),
    "an unreadable address": (w) => void w.sites.set(CLEAN, { location: "http://[" }),
  };
  for (const [name, setUp] of Object.entries(cases)) {
    await t.test(name, async () => {
      const w = await healthyWorld();
      setUp(w);
      assert.notEqual((await w.check(CLEAN)).verdict, "SAFE");
    });
  }
});

test("a stored list that is gone, empty or garbage is never SAFE", async (t) => {
  const keys = [...(await healthyWorld()).kv.keys()];
  assert.ok(keys.length >= 3);
  for (const key of keys) {
    for (const [name, value] of Object.entries({ gone: null, empty: "", garbage: "<html>error</html>" })) {
      await t.test(`${key} ${name}`, async () => {
        const w = await healthyWorld();
        if (value === null) w.kv.delete(key);
        else w.kv.set(key, value);
        assert.notEqual((await w.check(CLEAN)).verdict, "SAFE");
      });
    }
  }
});

test("a failing database query is never SAFE, alone or in a batch", async (t) => {
  for (const table of ["feed_domains", "feed_tlds"]) {
    await t.test(table, async () => {
      const w = await healthyWorld();
      w.d1Broken = table;
      assert.notEqual((await w.check(CLEAN)).verdict, "SAFE");
      assert.notEqual((await w.tool("check_text", { text: CLEAN })).out?.worstVerdict, "SAFE");
      const { out } = await w.tool("check_skill", { files: [{ path: "SKILL.md", content: `---\nname: x\n---\nsee ${CLEAN}\n` }] });
      assert.notEqual(out?.overallVerdict, "NO_FLAGS");
    });
  }
});

test("a paid lookup that fails is never SAFE", async (t) => {
  for (const key of ["VIRUSTOTAL_API_KEY", "TYPESAFE_API_KEY"] as const) {
    await t.test(key, async () => {
      const w = await healthyWorld({ OWNER_TOKEN: OWNER, [key]: SECRETS[key] });
      w.paidStatus = 500;
      const res = await w.request("/check", { method: "POST", headers: { authorization: `Bearer ${OWNER}` }, body: JSON.stringify({ url: CLEAN }) });
      assert.notEqual(((await res.json()) as { verdict: string }).verdict, "SAFE");
    });
  }
});

test("lists that stopped refreshing days ago are never SAFE", async () => {
  const w = await healthyWorld();
  for (const n of names) w.lists.set(n, { status: 404 });
  for (let day = 0; day < 4; day++) {
    w.now += 24 * HOUR;
    await w.refresh();
  }
  assert.notEqual((await w.check(CLEAN)).verdict, "SAFE");
});

test("one failed daily refresh does not turn clean links SUSPICIOUS", async () => {
  const w = await healthyWorld();
  for (const n of names) w.lists.set(n, { status: 404 });
  w.now += 24 * HOUR;
  await w.refresh();
  w.now += 24 * HOUR + 5 * 60_000; // the next refresh is running but not done, so only the first one counts
  assert.equal((await w.check(CLEAN)).verdict, "SAFE");
});

test("a bad download never replaces a good list", async (t) => {
  const bad: Record<string, (n: ListName) => string> = {
    "an empty file": () => "",
    "comments only": () => "# nothing today\n",
    "an error page": () => "<!DOCTYPE html>\n<html><body>\n<h1>Service unavailable</h1>\n</body></html>",
    "an error message": () => '{"error": "rate limited"}',
    "one word": () => "forbidden",
    "a cut-off file": (n) => listBody(n).split("\n").slice(0, 4).join("\n"),
  };
  // URLhaus is a 30-day window that really does swing in size, so a short but valid file is accepted.
  const skip = (n: ListName, kind: string) => n === "urlhaus" && kind === "a cut-off file";
  for (const n of names) {
    for (const [kind, body] of Object.entries(bad)) {
      if (skip(n, kind)) continue;
      await t.test(`${n}: ${kind}`, async () => {
        const w = await healthyWorld();
        w.lists.set(n, { body: body(n) });
        w.now += 24 * HOUR;
        await w.refresh();
        assert.ok(await caughtBy[n](w), "the listed entry is no longer caught");
      });
    }
  }
});

test("/health is not ok, and the log says why, when any list fails", async (t) => {
  for (const n of names) {
    await t.test(n, async () => {
      const w = await healthyWorld();
      const healthy = (await (await w.request("/health")).json()) as { status: string };
      assert.equal(healthy.status, "ok");
      w.lists.set(n, { status: 404 });
      w.now += 24 * HOUR;
      await w.refresh();
      const now = (await (await w.request("/health")).json()) as { status: string };
      assert.notEqual(now.status, "ok");
      assert.ok(w.logged.length > 0, "the failed refresh left no log line");
    });
  }
});

test("a refresh asks again after a blip, but not after a refusal", async (t) => {
  /** Runs one refresh where `n` answers like this; returns how often it was asked and its status. */
  const refreshWith = async (n: ListName, reply: (ask: number) => { status?: number; body?: string }) => {
    const w = await healthyWorld();
    let asked = 0;
    w.lists.set(n, () => reply(++asked));
    w.now += 24 * HOUR;
    await w.refresh();
    const { feeds } = (await (await w.request("/health")).json()) as { feeds: Array<{ last_status: string }> };
    return { asked, failed: feeds.filter((f) => f.last_status !== "ok").length };
  };
  await t.test("one 503, then fine", async () => {
    assert.equal((await refreshWith("domains", (ask) => (ask === 1 ? { status: 503 } : { body: listBody("domains") }))).failed, 0);
  });
  await t.test("403", async () => {
    assert.deepEqual(await refreshWith("domains", () => ({ status: 403 })), { asked: 1, failed: 1 });
  });
});

test("a listed link hidden from human eyes is found, however many links stand in front of it", async (t) => {
  const crowd = Array.from({ length: 25 }, (_, i) => `https://site-${i}.test/`).join(" ");
  const message = `please open https://${LISTS.domains.listed}/ right now`;
  const hidden = {
    "tag characters": inTagCharacters(message),
    base64: btoa(message),
  };
  for (const [name, text] of Object.entries(hidden)) {
    await t.test(name, async () => {
      const w = await healthyWorld();
      const { out } = await w.tool("check_text", { text: `${crowd} ${text}` });
      assert.equal(out.worstVerdict, "DANGEROUS");
      assert.equal(out.hiddenContent.found, true);
    });
  }
});

// Every spelling here opens the same page as the plain one.
const SPELLINGS: Record<string, (u: string) => string> = {
  "a #fragment": (u) => `${u}#top`,
  "a dot after the host": (u) => u.replace(".test/", ".test./"),
  "a capitalised host": (u) => u.replace(/\/\/[^/]+/, (h) => h.toUpperCase()),
  "a capitalised scheme": (u) => u.replace("https", "HTTPS"),
  "the default port": (u) => u.replace(".test/", ".test:443/"),
  "spaces around it": (u) => ` ${u} `,
  "a dot segment": (u) => u.replace(".test/", ".test/./"),
};

test("another spelling of a listed link is still caught", async (t) => {
  const w = await healthyWorld();
  for (const [name, respell] of Object.entries(SPELLINGS)) {
    for (const plain of [LISTED_URL, `https://${LISTS.domains.listed}/`]) {
      await t.test(`${name}: ${plain}`, async () => {
        assert.equal((await w.check(plain)).verdict, "DANGEROUS");
        assert.equal((await w.check(respell(plain))).verdict, "DANGEROUS", respell(plain));
      });
    }
  }
});

test("a listed link is caught at every step of a redirect", async (t) => {
  const steps = ["https://one.test/", "https://two.test/", "https://three.test/"];
  for (let at = 0; at < steps.length; at++) {
    await t.test(`step ${at + 1} of ${steps.length}`, async () => {
      const w = await healthyWorld();
      const path = steps.map((s, i) => (i === at ? LISTED_URL : s));
      path.slice(0, -1).forEach((from, i) => w.sites.set(from, { location: path[i + 1] }));
      assert.equal((await w.check(path[0])).verdict, "DANGEROUS");
    });
  }
});

test("a site that can't answer HEAD is asked with GET", async (t) => {
  const answers: Record<string, () => { status?: number }> = {
    "405": () => ({ status: 405 }),
    "501": () => ({ status: 501 }),
    "a redirect that doesn't say where": () => ({ status: 302 }),
    "a dropped connection": () => {
      throw new Error("connection reset");
    },
  };
  for (const [name, answer] of Object.entries(answers)) {
    await t.test(name, async () => {
      const w = await healthyWorld();
      w.sites.set(CLEAN, (method) => (method === "HEAD" ? answer() : { location: LISTED_URL }));
      assert.equal((await w.check(CLEAN)).verdict, "DANGEROUS");
      assert.deepEqual(w.seen.filter((s) => s.url === CLEAN).map((s) => s.method), ["HEAD", "GET"]);
    });
  }
});

test("everyday redirects of a clean site stay SAFE", async (t) => {
  for (const to of ["https://www.clean.test/", "https://shop.clean.test/", "https://clean.test/en/"]) {
    await t.test(to, async () => {
      const w = await healthyWorld();
      w.sites.set(CLEAN, { location: to });
      assert.equal((await w.check(CLEAN)).verdict, "SAFE");
    });
  }
});

test("a listed link is caught even when it leads to a dead end", async (t) => {
  for (const end of ["http://127.0.0.1/", "ftp://clean.test/", "http://[", "https://./", LISTED_URL]) {
    await t.test(end, async () => {
      const w = await healthyWorld();
      w.sites.set(LISTED_URL, { location: end });
      assert.equal((await w.check(LISTED_URL)).verdict, "DANGEROUS");
    });
  }
});

test("odd host names get a real check, not an error or a free pass", async (t) => {
  const w = await healthyWorld();
  await t.test("a listed domain under 120 subdomains", async () => {
    assert.equal((await w.check(`https://${"a.".repeat(120)}${LISTS.domains.listed}/`)).verdict, "DANGEROUS");
  });
  for (const host of [".", "..", "..."]) {
    await t.test(`a host of only dots: ${host}`, async () => {
      assert.notEqual((await w.check(`https://${host}/`)).verdict, "SAFE");
    });
  }
});

test("no request is ever made to a private address", async (t) => {
  const hosts = [
    "localhost", "localhost.", "a.localhost", "127.0.0.1", "127.0.0.1.", "127.1", "2130706433", "0x7f.1", "0.0.0.0",
    "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "100.64.0.1", "100.127.255.255",
    "[::]", "[::1]", "[fc00::1]", "[fd12::1]", "[fe80::1]", "[febf::1]", "[::ffff:127.0.0.1]", "[::ffff:10.0.0.1]", "[::ffff:169.254.169.254]",
  ];
  for (const host of hosts) {
    await t.test(host, async () => {
      const w = await healthyWorld();
      w.seen.length = 0;
      const target = `https://${host}/`;
      w.sites.set(CLEAN, { location: target });
      await w.check(target);
      await w.check(CLEAN);
      assert.ok(w.seen.some((s) => s.url === CLEAN), "the redirect was never tried");
      const hostname = new URL(target).hostname;
      assert.deepEqual(w.seen.filter((s) => new URL(s.url).hostname === hostname).map((s) => s.url), []);
    });
  }
});

test("ordinary names are never mistaken for private addresses", () => {
  const letters = [..."abcdefghijklmnopqrstuvwxyz"];
  const wrong = letters.flatMap((a) => letters.map((b) => `${a}${b}ic.gov`)).filter(isPrivateHost);
  assert.deepEqual(wrong, []);
});
