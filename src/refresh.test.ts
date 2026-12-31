import { test } from "node:test";
import assert from "node:assert/strict";
import { refreshAllFeeds, FEED_SOURCES, FeedHttpError, type FetchFn } from "./refresh.ts";
import { lookupFirstInParts, partKeys, URLHAUS_PARTS, _resetBlobCacheForTests, type WritableD1, type WritableKV } from "./feeds.ts";

const URLHAUS_KEYS = partKeys("feed:urlhaus", URLHAUS_PARTS);

// In-memory fake that understands the exact SQL shapes refresh.ts issues —
// real diff/write semantics, not a generic SQL engine (mirrors the fakeDb
// pattern already used in feeds.test.ts).
function fakeD1(seed: { feed_domains?: Row[]; feed_tlds?: Row[]; feed_meta?: Row[] } = {}): WritableD1 & {
  tables: Record<string, Row[]>;
} {
  const tables: Record<string, Row[]> = {
    feed_domains: seed.feed_domains ?? [],
    feed_tlds: seed.feed_tlds ?? [],
    feed_meta: seed.feed_meta ?? [],
  };

  // D1's real, hard limit — enforced here too so a regression to an oversized
  // CHUNK is caught by the test suite itself, not just discovered live in
  // production (which is exactly how this bug was originally found).
  const D1_MAX_BOUND_PARAMS = 100;

  return {
    tables,
    prepare(sql: string) {
      return {
        bind(...values: unknown[]) {
          if (values.length > D1_MAX_BOUND_PARAMS) {
            throw new Error(`D1_ERROR: too many SQL variables (${values.length} > ${D1_MAX_BOUND_PARAMS}): SQLITE_ERROR`);
          }
          return {
            async all<T>() {
              const sel = sql.match(/SELECT (\w+) AS v FROM (\w+) WHERE source = \?/);
              if (sel) {
                const [, col, table] = sel;
                const source = values[0];
                return { results: tables[table].filter((r) => r.source === source).map((r) => ({ v: r[col] })) as T[] };
              }
              return { results: [] as T[] };
            },
            async run() {
              const ins = sql.match(/INSERT OR IGNORE INTO (\w+) \((\w+), source\) VALUES/);
              if (ins) {
                const [, table, col] = ins;
                for (let i = 0; i < values.length; i += 2) {
                  const v = values[i], source = values[i + 1];
                  if (!tables[table].some((r) => r[col] === v && r.source === source)) {
                    tables[table].push({ [col]: v, source } as Row);
                  }
                }
                return { success: true };
              }
              const del = sql.match(/DELETE FROM (\w+) WHERE source = \? AND (\w+) IN/);
              if (del) {
                const [, table, col] = del;
                const source = values[0];
                const toDelete = new Set(values.slice(1));
                tables[table] = tables[table].filter((r) => !(r.source === source && toDelete.has(r[col])));
                return { success: true };
              }
              if (sql.includes("INSERT OR REPLACE INTO feed_meta")) {
                // Two shapes: success binds (source, now, count, now); failure binds
                // (source, now, status, …) and COALESCEs entry_count + last_ok from the old row.
                const [source, lastRefresh, ...rest] = values as [string, number, ...unknown[]];
                const failed = sql.includes("COALESCE");
                const prev = tables.feed_meta.find((r) => r.source === source);
                const row = failed
                  ? { last_status: rest[0], entry_count: prev?.entry_count ?? 0, last_ok: prev?.last_ok ?? null }
                  : { last_status: "ok", entry_count: rest[0], last_ok: rest[1] };
                tables.feed_meta = tables.feed_meta.filter((r) => r.source !== source);
                tables.feed_meta.push({ source, last_refresh: lastRefresh, ...row } as Row);
                return { success: true };
              }
              return { success: true };
            },
          };
        },
      };
    },
  };
}

type Row = Record<string, unknown>;

function fakeKv(seed: Record<string, string> = {}): WritableKV & { store: Map<string, string> } {
  const store = new Map<string, string>(Object.entries(seed));
  return {
    store,
    async get(key: string) {
      return store.get(key) ?? null;
    },
    async put(key: string, value: string) {
      store.set(key, value);
    },
  };
}

// Matches a fetched URL back to its source. Keyed sources (URLhaus) carry a
// "{secret}" placeholder, so match on the part before it.
function srcFor(url: string) {
  return FEED_SOURCES.find((s) => url.startsWith(s.url.split("{secret}")[0]))!;
}

// "+" and "/" change under encodeURIComponent, so both scrub forms get exercised.
const SECRETS = { URLHAUS_AUTH_KEY: "test+key/123" };

// Canned text per source URL — order-independent, keyed by source name via FEED_SOURCES.
function fetchTextFor(overrides: Record<string, string> = {}): FetchFn {
  return async (url: string) => {
    const src = srcFor(url);
    if (overrides[src.name] !== undefined) return overrides[src.name];
    return "# comment\nexample-a.com\nexample-b.com\n";
  };
}

test("D1 feed: diffs current rows against fresh fetch, applies only the delta", async () => {
  const db = fakeD1({
    feed_domains: [
      { domain: "stays.com", source: "HaGeZi-Shortener" },
      { domain: "gone.com", source: "HaGeZi-Shortener" },
    ],
  });
  const kv = fakeKv();
  const fetchText = fetchTextFor({
    "HaGeZi-Shortener": "stays.com\nnew.com\n", // gone.com dropped, new.com added
  });

  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
  const outcome = results.find((r) => r.source === "HaGeZi-Shortener")!;

  assert.equal(outcome.status, "ok");
  assert.equal(outcome.added, 1);
  assert.equal(outcome.removed, 1);
  assert.equal(outcome.entryCount, 2);

  const finalDomains = db.tables.feed_domains.filter((r) => r.source === "HaGeZi-Shortener").map((r) => r.domain);
  assert.deepEqual(finalDomains.sort(), ["new.com", "stays.com"]);
});

test("D1 feed: a diff larger than one chunk applies correctly across multiple statements (real prod bug, SPEC §20 bug #19 — D1's 100-bound-param limit)", async () => {
  // 90 rows added + 90 removed forces at least 3 chunked INSERT/DELETE
  // statements at CHUNK=40. The original CHUNK=400 (800 params for INSERT)
  // silently exceeded D1's real 100-bound-parameter limit — but only feeds
  // with actual diff churn ever hit it, so a tiny 1-2-row test diff never
  // caught it. This test exists specifically to keep that class of bug caught.
  const staying = Array.from({ length: 10 }, (_, i) => ({ domain: `stays-${i}.com`, source: "HaGeZi-Shortener" }));
  const going = Array.from({ length: 90 }, (_, i) => ({ domain: `gone-${i}.com`, source: "HaGeZi-Shortener" }));
  const db = fakeD1({ feed_domains: [...staying, ...going] });
  const kv = fakeKv();
  const freshLines = [
    ...staying.map((r) => r.domain),
    ...Array.from({ length: 90 }, (_, i) => `new-${i}.com`),
  ].join("\n");
  const fetchText = fetchTextFor({ "HaGeZi-Shortener": freshLines });

  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
  const outcome = results.find((r) => r.source === "HaGeZi-Shortener")!;

  assert.equal(outcome.status, "ok", `expected success, got: ${outcome.error}`);
  assert.equal(outcome.added, 90);
  assert.equal(outcome.removed, 90);

  const finalDomains = new Set(db.tables.feed_domains.filter((r) => r.source === "HaGeZi-Shortener").map((r) => r.domain));
  assert.equal(finalDomains.size, 100); // 10 staying + 90 new
  assert.ok(staying.every((r) => finalDomains.has(r.domain)));
  assert.ok(going.every((r) => !finalDomains.has(r.domain)));
});

test("D1 feed: no-op diff when nothing changed (zero writes needed)", async () => {
  const db = fakeD1({ feed_tlds: [{ tld: "actor", source: "HaGeZi-AbusedTLD" }] });
  const kv = fakeKv();
  const fetchText = fetchTextFor({ "HaGeZi-AbusedTLD": "actor\n" });

  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
  const outcome = results.find((r) => r.source === "HaGeZi-AbusedTLD")!;
  assert.equal(outcome.added, 0);
  assert.equal(outcome.removed, 0);
});

test("KV feed: full-blob overwrite, no diff logic", async () => {
  const db = fakeD1();
  const kv = fakeKv();
  const fetchText = fetchTextFor({ "HaGeZi-TIF-domains": "evil-c.com\nevil-a.com\nevil-b.com\n" });

  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
  const outcome = results.find((r) => r.source === "HaGeZi-TIF-domains")!;

  assert.equal(outcome.status, "ok");
  assert.equal(outcome.entryCount, 3);
  // Written sorted with the header, so lookups binary-search it instead of parsing it (1102 fix).
  assert.equal(kv.store.get("feed:tif-domains"), "#sorted-v1\nevil-a.com\nevil-b.com\nevil-c.com");
});

test("one failing source does not block the other five (Promise.allSettled isolation)", async (t) => {
  t.mock.method(console, "error", () => {});
  const db = fakeD1();
  const kv = fakeKv();
  const fetchText: FetchFn = async (url) => {
    const src = srcFor(url);
    if (src.name === "URLhaus") throw new Error("upstream is down");
    return "example.com\n";
  };

  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS, 0);
  assert.equal(results.length, FEED_SOURCES.length);

  const failed = results.find((r) => r.source === "URLhaus")!;
  assert.equal(failed.status, "error");
  assert.match(failed.error!, /upstream is down/);

  const others = results.filter((r) => r.source !== "URLhaus");
  assert.ok(others.every((r) => r.status === "ok"), "every other source should still succeed");
});

test("a failed source writes an error status to feed_meta, not silently skipped", async (t) => {
  t.mock.method(console, "error", () => {});
  const db = fakeD1({ feed_meta: [{ source: "URLhaus", last_refresh: 1, last_status: "ok", entry_count: 99 }] });
  const kv = fakeKv();
  const fetchText: FetchFn = async (url) => {
    const src = srcFor(url);
    if (src.name === "URLhaus") throw new Error("timeout");
    return "example.com\n";
  };

  await refreshAllFeeds(db, kv, 2000, fetchText, SECRETS, 0);
  const meta = db.tables.feed_meta.find((r) => r.source === "URLhaus")!;
  assert.match(meta.last_status as string, /error: timeout/);
  assert.equal(meta.last_refresh, 2000);
  // entry_count preserved from before (COALESCE), not zeroed out on a transient failure
  assert.equal(meta.entry_count, 99);
});

test("refreshes all 6 declared feeds, none silently dropped", async () => {
  const db = fakeD1();
  const kv = fakeKv();
  const results = await refreshAllFeeds(db, kv, 1000, fetchTextFor(), SECRETS);
  assert.equal(results.length, 6);
  assert.deepEqual(
    results.map((r) => r.source).sort(),
    ["HaGeZi-AbusedTLD", "HaGeZi-Entropy-NRD-7d", "HaGeZi-Shortener", "HaGeZi-TIF-domains", "HaGeZi-TIF-ips", "URLhaus"],
  );
});

// --- URLhaus via abuse.ch Auth-Key (2026-10-24: /downloads/ returns 410 Gone) ---

const URLHAUS_CSV = [
  "################################################################",
  "# abuse.ch URLhaus Database Dump (CSV - recent URLs only)      #",
  "# id,dateadded,url,url_status,last_online,threat,tags,urlhaus_link,reporter",
  '"1","2026-10-24 10:00:00","http://bad.example/a.exe","online","2026-10-24 10:00:00","malware_download","exe","https://urlhaus.abuse.ch/url/1/","r"',
  '"2","2026-10-24 10:00:00","http://gone.example/b","offline","","malware_download","","https://urlhaus.abuse.ch/url/2/","r"',
  '"3","2026-10-24 10:00:00","http://bad.example/x?a=1,b=""q""","online","","malware_download","","https://urlhaus.abuse.ch/url/3/","r"',
  "",
].join("\n");

test("URLhaus: fetches the keyed export and stores only ONLINE urls (quoted commas and quotes intact)", async () => {
  const db = fakeD1();
  const kv = fakeKv();
  const seen: string[] = [];
  const fetchText: FetchFn = async (url) => {
    seen.push(url);
    return srcFor(url).name === "URLhaus" ? URLHAUS_CSV : "example.com\n";
  };
  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
  const outcome = results.find((r) => r.source === "URLhaus")!;
  assert.equal(outcome.status, "ok");
  assert.equal(outcome.entryCount, 2);
  assert.ok(seen.includes("https://urlhaus-api.abuse.ch/v2/files/exports/test%2Bkey%2F123/recent.csv"));
  const stored = URLHAUS_KEYS.flatMap((k) => kv.store.get(k)!.split("\n").slice(1).filter(Boolean));
  assert.deepEqual(stored.sort(), ["http://bad.example/a.exe", 'http://bad.example/x?a=1,b="q"']);
});

test("URLhaus: missing URLHAUS_AUTH_KEY is a loud error, no fetch, other feeds unaffected", async () => {
  const db = fakeD1();
  const kv = fakeKv();
  const seen: string[] = [];
  const fetchText: FetchFn = async (url) => {
    seen.push(url);
    return "example.com\n";
  };
  const results = await refreshAllFeeds(db, kv, 1000, fetchText, {});
  const outcome = results.find((r) => r.source === "URLhaus")!;
  assert.equal(outcome.status, "error");
  assert.match(outcome.error!, /URLHAUS_AUTH_KEY/);
  assert.ok(!seen.some((u) => u.includes("urlhaus")), "must not fetch without the key");
  assert.ok(results.filter((r) => r.source !== "URLhaus").every((r) => r.status === "ok"));
});

test("URLhaus: the key never reaches feed_meta or the returned error (public via /health)", async () => {
  const db = fakeD1();
  const kv = fakeKv();
  const fetchText: FetchFn = async (url) => {
    if (srcFor(url).name === "URLhaus") throw new Error(`fetch ${url} -> HTTP 401`);
    return "example.com\n";
  };
  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
  const outcome = results.find((r) => r.source === "URLhaus")!;
  const meta = db.tables.feed_meta.find((r) => r.source === "URLhaus")!;
  for (const text of [outcome.error!, meta.last_status as string]) {
    assert.ok(!text.includes("test+key/123") && !text.includes("test%2Bkey%2F123"), `key leaked: ${text}`);
    assert.match(text, /\[redacted\]/);
  }
});

test("URLhaus: a 200 that isn't the export, or has no online rows, is an error and keeps the existing blob", async () => {
  for (const body of ['{"query_status":"unknown_auth_key"}', URLHAUS_CSV.replace(/"online"/g, '"offline"')]) {
    const db = fakeD1();
    const kept = Object.fromEntries(URLHAUS_KEYS.map((k) => [k, "#sorted-v1\nhttp://kept.example/"]));
    const kv = fakeKv(kept);
    const fetchText: FetchFn = async (url) => (srcFor(url).name === "URLhaus" ? body : "example.com\n");
    const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS);
    const outcome = results.find((r) => r.source === "URLhaus")!;
    assert.equal(outcome.status, "error");
    for (const k of URLHAUS_KEYS) assert.equal(kv.store.get(k), kept[k], "existing blob must not be wiped");
  }
});

test("URLhaus: a refresh that stops halfway hides no link that is in both lists", async () => {
  const row = (u: string) => `"1","2026-12-31 00:00:00","${u}","online","","malware_download","","https://urlhaus.abuse.ch/","r"`;
  // The new links sort before the shared ones and the old links after, so every shared one moves.
  const csv = (day: string) => ["# abuse.ch URLhaus", ...Array.from({ length: 400 }, (_, i) => row(i % 2 ? `http://both-${i}.example/` : `http://${day}-${i}.example/`))].join("\n");
  const kv = fakeKv();
  const refresh = async (day: string) =>
    (await refreshAllFeeds(fakeD1(), kv, 1000, fetchTextFor({ URLhaus: csv(day) }), SECRETS)).find((r) => r.source === "URLhaus")!;
  assert.equal((await refresh("z-old")).status, "ok");

  const put = kv.put;
  let left = 3;
  kv.put = async (k, v) => {
    if (k.startsWith("feed:urlhaus") && left-- <= 0) throw new Error("KV PUT failed");
    return put(k, v);
  };
  assert.equal((await refresh("a-new")).status, "error");
  const all = URLHAUS_KEYS.map((k) => kv.store.get(k)!).join("\n");
  assert.ok(all.includes("a-new-") && all.includes("z-old-"), "the parts should be a mix of both days");

  _resetBlobCacheForTests();
  for (let i = 1; i < 400; i += 2) {
    assert.ok(await lookupFirstInParts(kv, "feed:urlhaus", URLHAUS_PARTS, [`http://both-${i}.example/`], "URLhaus"), `both-${i}`);
  }
  _resetBlobCacheForTests();
});

// A 200 with the wrong body must not replace a good list: every domain that was
// listed would come back SAFE, with /health still saying ok.
test("every plain list: an empty download or a web page is an error, and the last good list stays", async () => {
  const bodies = {
    empty: "",
    "comments only": "# Title: x\n# Entries: 0\n",
    "web page": "<!DOCTYPE html>\n<html>\n<head><title>Error</title></head>\n<body>\n<p>Something went wrong</p>\n</body>\n</html>\n",
    "plain-text error": "404: Not Found",
  };
  for (const src of FEED_SOURCES.filter((s) => s.format === undefined)) {
    for (const [what, body] of Object.entries(bodies)) {
      const kept = src.kind === "kv" ? "#sorted-v1\nlisted.example" : "";
      const db = fakeD1({ feed_domains: [{ domain: "listed.example", source: src.name }], feed_tlds: [{ tld: "tk", source: src.name }] });
      const kv = fakeKv(src.kvKey ? { [src.kvKey]: kept } : {});
      const results = await refreshAllFeeds(db, kv, 1000, fetchTextFor({ [src.name]: body }), SECRETS);
      const label = `${src.name}, ${what}`;
      const outcome = results.find((r) => r.source === src.name)!;
      assert.equal(outcome.status, "error", label);
      assert.match(outcome.error ?? "", /keeping the last good list/, label);
      if (src.kvKey) assert.equal(kv.store.get(src.kvKey), kept, label);
      if (src.table === "feed_domains") assert.ok(db.tables.feed_domains.some((r) => r.domain === "listed.example"), label);
      if (src.table === "feed_tlds") assert.ok(db.tables.feed_tlds.some((r) => r.tld === "tk"), label);
    }
  }
});

test("every plain list: a download that lost more than half its entries is an error, and the last good list stays", async () => {
  const names = (n: number) => Array.from({ length: n }, (_, i) => `d${i}.example`).join("\n");
  for (const src of FEED_SOURCES.filter((s) => s.format === undefined)) {
    for (const [body, want] of [["Unauthorized", "error"], [names(49), "error"], [names(50), "ok"]] as const) {
      const kept = "#sorted-v1\nlisted.example";
      const db = fakeD1({
        feed_domains: [{ domain: "listed.example", source: src.name }],
        feed_tlds: [{ tld: "tk", source: src.name }],
        feed_meta: [{ source: src.name, last_refresh: 1, last_status: "ok", entry_count: 100, last_ok: 1 }],
      });
      const kv = fakeKv(src.kvKey ? { [src.kvKey]: kept } : {});
      const outcome = (await refreshAllFeeds(db, kv, 1000, fetchTextFor({ [src.name]: body }), SECRETS)).find((r) => r.source === src.name)!;
      const label = `${src.name}, ${body.slice(0, 12)}, want ${want}`;
      assert.equal(outcome.status, want, label);
      const meta = db.tables.feed_meta.find((r) => r.source === src.name)!;
      assert.equal(meta.last_ok, want === "ok" ? 1000 : 1, label);
      assert.equal(meta.entry_count, want === "ok" ? 50 : 100, label);
      if (want === "ok") continue;
      if (src.kvKey) assert.equal(kv.store.get(src.kvKey), kept, label);
      if (src.table === "feed_domains") assert.ok(db.tables.feed_domains.some((r) => r.domain === "listed.example"), label);
      if (src.table === "feed_tlds") assert.ok(db.tables.feed_tlds.some((r) => r.tld === "tk"), label);
    }
  }
});

test("a plain list with real-looking entries is accepted: domains, endings, IPv4, IPv6, ranges", async () => {
  const body = "a-b.example\nxn--pple-43d.com\ntk\n192.0.2.7\n2001:db8::1\n198.51.100.0/24\n_dmarc.example.com\r\n";
  const results = await refreshAllFeeds(fakeD1(), fakeKv(), 1000, fetchTextFor({ "HaGeZi-TIF-ips": body }), SECRETS);
  const outcome = results.find((r) => r.source === "HaGeZi-TIF-ips")!;
  assert.equal(outcome.status, "ok", outcome.error);
  assert.equal(outcome.entryCount, 7);
});

test("retry: a download that fails once then succeeds is ok, with no error logged", async (t) => {
  const err = t.mock.method(console, "error", () => {});
  const db = fakeD1();
  const kv = fakeKv();
  let tifCalls = 0;
  const fetchText: FetchFn = async (url) => {
    if (srcFor(url).name === "HaGeZi-TIF-domains" && ++tifCalls === 1) throw new Error("fetch -> HTTP 503");
    return "example.com\n";
  };

  const results = await refreshAllFeeds(db, kv, 1000, fetchText, SECRETS, 0);
  assert.equal(tifCalls, 2);
  assert.equal(results.find((r) => r.source === "HaGeZi-TIF-domains")!.status, "ok");
  assert.equal(kv.store.get("feed:tif-domains")?.includes("example.com"), true);
  // (URLhaus logs its own error here: "example.com" isn't a URLhaus export.)
  assert.ok(!err.mock.calls.some((c) => String(c.arguments[0]).includes("HaGeZi-TIF-domains")), "a recovered feed must not log an error");
});

test("retry: waits retryDelayMs before the second attempt", async (t) => {
  t.mock.method(console, "error", () => {});
  const times: number[] = [];
  const fetchText: FetchFn = async (url) => {
    if (srcFor(url).name !== "HaGeZi-Shortener") return "example.com\n";
    times.push(Date.now());
    throw new Error("down");
  };

  await refreshAllFeeds(fakeD1(), fakeKv(), 1000, fetchText, SECRETS, 50);
  assert.equal(times.length, 2);
  assert.ok(times[1] - times[0] >= 45, `gap was ${times[1] - times[0]}ms`);
});

test("retry: two failures give up after exactly 2 attempts and log one error with the key scrubbed", async (t) => {
  const err = t.mock.method(console, "error", () => {});
  const db = fakeD1();
  let urlhausCalls = 0;
  const fetchText: FetchFn = async (url) => {
    if (srcFor(url).name !== "URLhaus") return "example.com\n";
    urlhausCalls++;
    throw new Error(`fetch ${url} -> HTTP 502`); // the real fetcher puts the keyed URL in its error
  };

  const results = await refreshAllFeeds(db, fakeKv(), 1000, fetchText, SECRETS, 0);
  assert.equal(urlhausCalls, 2);
  assert.equal(results.find((r) => r.source === "URLhaus")!.status, "error");
  assert.equal(err.mock.callCount(), 1);
  const logged = String(err.mock.calls[0].arguments[0]);
  assert.match(logged, /feed refresh failed: URLhaus: .*HTTP 502/);
  assert.ok(!logged.includes(SECRETS.URLHAUS_AUTH_KEY) && !logged.includes(encodeURIComponent(SECRETS.URLHAUS_AUTH_KEY)), "secret leaked into the log line");
});

test("retry: a missing secret or an unparseable 200 is not retried", async (t) => {
  t.mock.method(console, "error", () => {});
  let calls = 0;
  const notExport: FetchFn = async (url) => {
    if (srcFor(url).name === "URLhaus") calls++;
    return srcFor(url).name === "URLhaus" ? "<html>not the export</html>" : "example.com\n";
  };
  await refreshAllFeeds(fakeD1(), fakeKv(), 1000, notExport, SECRETS, 0);
  assert.equal(calls, 1, "parse failure must not trigger a second download");

  calls = 0;
  await refreshAllFeeds(fakeD1(), fakeKv(), 1000, notExport, {}, 0);
  assert.equal(calls, 0, "missing secret must not download at all");
});

// Through the real defaultFetchFeedText (global fetch stubbed), so the HTTP
// status reaches the retry gate the way production sees it.
async function urlhausAttempts(t: { mock: { method: Function } }, upstream: () => Promise<Response>): Promise<number> {
  t.mock.method(console, "error", () => {});
  let calls = 0;
  const original = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    if (srcFor(String(input)).name !== "URLhaus") return new Response("example.com\n");
    calls++;
    return upstream();
  }) as typeof fetch;
  try {
    await refreshAllFeeds(fakeD1(), fakeKv(), 1000, undefined, SECRETS, 0);
  } finally {
    globalThis.fetch = original;
  }
  return calls;
}

test("retry: a 401 (bad key) is permanent and not retried", async (t) => {
  assert.equal(await urlhausAttempts(t, async () => new Response("unauthorized", { status: 401 })), 1);
});

test("retry: 404 is permanent too; 5xx, 429 and network errors are retried once", async (t) => {
  assert.equal(await urlhausAttempts(t, async () => new Response("gone", { status: 404 })), 1);
  assert.equal(await urlhausAttempts(t, async () => new Response("down", { status: 503 })), 2);
  assert.equal(await urlhausAttempts(t, async () => new Response("slow down", { status: 429 })), 2);
  assert.equal(await urlhausAttempts(t, async () => { throw new TypeError("fetch failed"); }), 2);
  assert.equal(await urlhausAttempts(t, async () => { throw new DOMException("The operation timed out.", "TimeoutError"); }), 2);
});

test("timeout: URLhaus gets 240 s on both tries, every other list keeps 30 s", async (t) => {
  t.mock.method(console, "error", () => {});
  const limits = new Map<AbortSignal, number>();
  const realTimeout = AbortSignal.timeout.bind(AbortSignal);
  t.mock.method(AbortSignal, "timeout", (ms: number) => {
    const signal = realTimeout(ms);
    limits.set(signal, ms);
    return signal;
  });
  const seen: Record<string, (number | undefined)[]> = {};
  t.mock.method(globalThis, "fetch", async (input: RequestInfo | URL, init?: RequestInit) => {
    const { name } = srcFor(String(input));
    (seen[name] ??= []).push(limits.get(init!.signal!));
    return name === "URLhaus" ? new Response("down", { status: 503 }) : new Response("example.com\n");
  });
  await refreshAllFeeds(fakeD1(), fakeKv(), 1000, undefined, SECRETS, 0);
  const expected = Object.fromEntries(FEED_SOURCES.map((s) => [s.name, s.name === "URLhaus" ? [240_000, 240_000] : [30_000]]));
  assert.deepEqual(seen, expected);
});

test("last_ok: a success sets it to now; a failure keeps the last success instead of overwriting it", async (t) => {
  t.mock.method(console, "error", () => {});
  const db = fakeD1({ feed_meta: [{ source: "URLhaus", last_refresh: 500, last_status: "ok", entry_count: 99, last_ok: 500 }] });
  const fetchText: FetchFn = async (url) => {
    if (srcFor(url).name === "URLhaus") throw new FeedHttpError(url, 401);
    return "example.com\n";
  };

  await refreshAllFeeds(db, fakeKv(), 2000, fetchText, SECRETS, 0);
  const urlhaus = db.tables.feed_meta.find((r) => r.source === "URLhaus")!;
  assert.equal(urlhaus.last_refresh, 2000, "last_refresh is the last attempt");
  assert.equal(urlhaus.last_ok, 500, "a failed refresh must not move last_ok");
  const shortener = db.tables.feed_meta.find((r) => r.source === "HaGeZi-Shortener")!;
  assert.equal(shortener.last_ok, 2000, "a successful refresh sets last_ok");
});
