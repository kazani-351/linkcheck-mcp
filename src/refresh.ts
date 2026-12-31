// Cron feed refresh (SPEC §6, §9, §18). Two shapes, matching the storage tier
// each feed lives in:
//   - D1 (small feeds): diff against current rows, apply only the delta
//     (INSERT the added, DELETE the removed) — a full replace would blow the
//     ~100k-writes/day free-tier ceiling on repeated runs even though each
//     individual feed is small.
//   - KV (large feeds): a full overwrite per refresh — a PUT (four for URLhaus) is
//     cheap regardless of list size, and diffing 166K-582K entries in a Worker
//     just to save one KV write isn't worth the complexity (SPEC §6).
import { partKey, partKeys, toSortedBlob, URLHAUS_PARTS, type WritableD1, type WritableKV } from "./feeds.ts";

const FETCH_TIMEOUT_MS = 30_000;
// The cron runs once a day, so a single blip upstream would leave a feed a full
// day stale. One retry after a short pause covers transient errors (network,
// timeout, 5xx, 429); a 4xx like a bad key (401/403) or a moved feed (404) won't
// change in 2s and isn't retried. A feed that fails for good is reported as one
// (feed_meta + console.error).
const RETRY_DELAY_MS = 2_000;
// Past this, a feed's data is too old to back a SAFE. The cron is daily, so one
// failed day keeps yesterday's list in use for up to 48h plus the time the next
// refresh takes; the extra 2h covers that. Two failed days in a row go past it.
export const STALE_AFTER_MS = 50 * 60 * 60 * 1000;
// D1's real limit is 100 bound parameters per query (verified against docs AND
// hit live in production — a prior guess of 400 rows/statement, based on
// vanilla SQLite's much higher 999-variable default, failed for real on
// URLhaus with "too many SQL variables"). INSERT uses 2 params/row (value +
// source); DELETE uses 1/row + 1 for the source clause. 40 rows keeps both
// comfortably under 100 (80 and 41 respectively) with headroom.
const CHUNK = 40;

export interface FeedSource {
  name: string; // matches feed_meta.source
  url: string;
  kind: "d1" | "kv";
  table?: "feed_domains" | "feed_tlds"; // d1 only
  column?: "domain" | "tld"; // d1 only
  kvKey?: string; // kv only
  parts?: number; // kv only: split over this many values, for a list too big for one
  // Keyed sources: the URL holds "{secret}", filled in at fetch time from this
  // Worker secret. Never inlined here, and scrubbed from every error message,
  // because feed_meta.last_status is served publicly at /health.
  secret?: keyof FeedSecrets;
  format?: "urlhaus-csv-online"; // default: one entry per line
  timeoutMs?: number; // default: FETCH_TIMEOUT_MS
}

export interface FeedSecrets {
  URLHAUS_AUTH_KEY?: string;
}

// GitLab, not GitHub: the hagezi GitHub account answered 404 on 2026-12-31. HaGeZi's
// README lists this as an official mirror, updated once a day.
const HAGEZI = "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists";

export const FEED_SOURCES: FeedSource[] = [
  // abuse.ch retired /downloads/ (HTTP 410, 2026-10-24); exports now need a free
  // Auth-Key. recent.csv = URLs added in the last 30 days; we keep only "online".
  // KV, not D1: the switch to recent.csv made a ~34K-row diff (2 rows_written
  // each, PK index) that hit 76% of the free 100K/day and died at the
  // 1,000-subrequest cap mid-run (2026-10-25). KV takes a PUT
  // per value, but a value stops at 25 MiB, hence `parts`.
  {
    name: "URLhaus",
    url: "https://urlhaus-api.abuse.ch/v2/files/exports/{secret}/recent.csv",
    kind: "kv",
    kvKey: "feed:urlhaus",
    parts: URLHAUS_PARTS,
    secret: "URLHAUS_AUTH_KEY",
    format: "urlhaus-csv-online",
    // Its download speed varies: two tries of 90 s each ran out on 2026-12-31, hours after
    // one made it. Two tries of 240 s still fit the cron's 15 minutes.
    timeoutMs: 240_000,
  },
  {
    name: "HaGeZi-Shortener",
    url: `${HAGEZI}/wildcard/urlshortener-onlydomains.txt`,
    kind: "d1",
    table: "feed_domains",
    column: "domain",
  },
  {
    name: "HaGeZi-AbusedTLD",
    url: `${HAGEZI}/wildcard/spam-tlds-onlydomains.txt`,
    kind: "d1",
    table: "feed_tlds",
    column: "tld",
  },
  {
    name: "HaGeZi-TIF-domains",
    url: `${HAGEZI}/wildcard/tif.mini-onlydomains.txt`,
    kind: "kv",
    kvKey: "feed:tif-domains",
  },
  {
    name: "HaGeZi-TIF-ips",
    url: `${HAGEZI}/ips/tif.txt`,
    kind: "kv",
    kvKey: "feed:tif-ips",
  },
  {
    name: "HaGeZi-Entropy-NRD-7d",
    url: `${HAGEZI}/domains/dga7.txt`,
    kind: "kv",
    kvKey: "feed:entropy-nrd",
  },
];

export interface FetchFn {
  (url: string, timeoutMs?: number): Promise<string>;
}

/** A non-2xx feed response; `status` lets the refresh tell transient from permanent. */
export class FeedHttpError extends Error {
  status: number;
  constructor(url: string, status: number) {
    super(`fetch ${url} -> HTTP ${status}`);
    this.status = status;
  }
}

/** Anything that isn't an HTTP answer (network error, timeout) is transient, as are 5xx and 429. */
function isTransient(e: unknown): boolean {
  return !(e instanceof FeedHttpError) || e.status >= 500 || e.status === 429;
}

/** Default fetcher: real network, strips comment/blank lines. Injectable so
 *  diff/write logic below can be unit-tested without hitting the internet. */
export const defaultFetchFeedText: FetchFn = async (url: string, timeoutMs = FETCH_TIMEOUT_MS): Promise<string> => {
  const res = await fetch(url, { signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) throw new FeedHttpError(url, res.status);
  return res.text();
};

// What one entry can look like: a domain, a TLD, an IP or a range. No spaces, no "<".
const PLAIN_ENTRY = /^[\w.:/-]+$/;
const SHAPE_SAMPLE = 100;

/** One entry per line, comments dropped. Throws on a 200 that isn't a list (empty
 *  body, error page): writing it would wipe the good list while recording "ok".
 *  The five real lists had no odd line in 840K entries (2026-12-24); up to 1 in 10
 *  of the first 100 is allowed, so one stray line can't block a refresh. */
function parseLines(text: string): string[] {
  const lines = text
    .split("\n")
    .map((l) => l.trim())
    .filter((l) => l && !l.startsWith("#"));
  if (lines.length === 0) throw new Error("download has no entries; keeping the last good list");
  const sample = lines.slice(0, SHAPE_SAMPLE);
  const odd = sample.filter((l) => !PLAIN_ENTRY.test(l)).length;
  if (odd > sample.length / 10) throw new Error("download is not a list; keeping the last good list");
  return lines;
}

/** One CSV record, RFC 4180 quoting ("" = literal quote). URLhaus quotes every field. */
function parseCsvLine(line: string): string[] {
  const fields: string[] = [];
  let cur = "";
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quoted) {
      if (c === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cur += c;
    } else if (c === '"') quoted = true;
    else if (c === ",") {
      fields.push(cur);
      cur = "";
    } else cur += c;
  }
  fields.push(cur);
  return fields;
}

const URLHAUS_ROW = /^"(?:[^"]|"")*","(?:[^"]|"")*","((?:[^"]|"")*)","([^"]*)"/;

/** URLhaus export: columns id,dateadded,url,url_status,... — keep url where url_status is "online". */
export function parseUrlhausOnline(text: string): string[] {
  // A 200 that isn't the export (auth-error JSON, HTML notice, changed columns)
  // would parse to zero URLs, and the refresh would then overwrite the URLhaus blob
  // with nothing while recording "ok" — silent detection loss. Throw instead:
  // feed_meta gets an error row and the existing blob stays.
  if (!text.includes("# abuse.ch URLhaus")) throw new Error("URLhaus: response is not the abuse.ch export (header missing)");
  const out: string[] = [];
  for (const line of text.split("\n")) {
    const l = line.trim();
    if (!l || l.startsWith("#")) continue;
    // Fast path: every URLhaus field is quoted, so one anchored regex pulls
    // url + url_status without walking 16 MB char by char (1.9 s CPU → see bench).
    const m = URLHAUS_ROW.exec(l);
    const f = m ? null : parseCsvLine(l);
    const url = m ? m[1].replace(/""/g, '"') : f![2];
    const status = m ? m[2] : f![3];
    if (status === "online" && url) out.push(url);
  }
  if (out.length === 0) throw new Error("URLhaus: export parsed to 0 online URLs; refusing to wipe the feed");
  return out;
}

function chunk<T>(items: T[], size: number): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) out.push(items.slice(i, i + size));
  return out;
}

export interface RefreshOutcome {
  source: string;
  status: "ok" | "error";
  entryCount: number;
  added?: number;
  removed?: number;
  error?: string;
}

/** Diff a D1 feed's current rows against a fresh fetch, apply only the delta. */
async function refreshD1Feed(db: WritableD1, src: FeedSource, freshLines: string[], now: number): Promise<RefreshOutcome> {
  const table = src.table!;
  const column = src.column!;
  const fresh = new Set(freshLines);

  const { results } = await db.prepare(`SELECT ${column} AS v FROM ${table} WHERE source = ?`).bind(src.name).all<{ v: string }>();
  const current = new Set(results.map((r) => r.v));

  const added = [...fresh].filter((v) => !current.has(v));
  const removed = [...current].filter((v) => !fresh.has(v));

  for (const batch of chunk(added, CHUNK)) {
    const placeholders = batch.map(() => "(?, ?)").join(",");
    const values = batch.flatMap((v) => [v, src.name]);
    await db.prepare(`INSERT OR IGNORE INTO ${table} (${column}, source) VALUES ${placeholders}`).bind(...values).run();
  }
  for (const batch of chunk(removed, CHUNK)) {
    const placeholders = batch.map(() => "?").join(",");
    await db
      .prepare(`DELETE FROM ${table} WHERE source = ? AND ${column} IN (${placeholders})`)
      .bind(src.name, ...batch)
      .run();
  }

  await db
    .prepare("INSERT OR REPLACE INTO feed_meta (source, last_refresh, last_status, entry_count, last_ok) VALUES (?, ?, 'ok', ?, ?)")
    .bind(src.name, now, fresh.size, now)
    .run();

  return { source: src.name, status: "ok", entryCount: fresh.size, added: added.length, removed: removed.length };
}

/** Every KV key a feed is stored under. */
export const kvKeysOf = (src: FeedSource): string[] =>
  !src.kvKey ? [] : src.parts ? partKeys(src.kvKey, src.parts) : [src.kvKey];

/** Large feeds: full overwrite, no diff (SPEC §6). */
async function refreshKvFeed(db: WritableD1, kv: WritableKV, src: FeedSource, freshLines: string[], now: number): Promise<RefreshOutcome> {
  if (src.parts) {
    const byKey = new Map(kvKeysOf(src).map((k): [string, string[]] => [k, []]));
    for (const l of freshLines) byKey.get(partKey(src.kvKey!, src.parts, l))!.push(l);
    for (const [key, lines] of byKey) await kv.put(key, toSortedBlob(lines));
  } else await kv.put(src.kvKey!, toSortedBlob(freshLines));
  await db
    .prepare("INSERT OR REPLACE INTO feed_meta (source, last_refresh, last_status, entry_count, last_ok) VALUES (?, ?, 'ok', ?, ?)")
    .bind(src.name, now, freshLines.length, now)
    .run();
  return { source: src.name, status: "ok", entryCount: freshLines.length };
}

/** A one-word error body or a cut-off download can still look like a list, so
 *  a plain list that lost more than half its entries since the last good refresh is
 *  refused. If a list really did shrink that much, set its feed_meta.entry_count to
 *  0 to accept the new size; until then checks turn SUSPICIOUS once it is stale. */
async function refuseShrunkList(db: WritableD1, src: FeedSource, count: number): Promise<void> {
  const { results } = await db.prepare("SELECT entry_count AS v FROM feed_meta WHERE source = ?").bind(src.name).all<{ v: number }>();
  const before = results[0]?.v ?? 0;
  if (count * 2 < before) throw new Error(`download shrank from ${before} to ${count} entries; keeping the last good list`);
}

/** Refreshes all feeds. Each source is isolated (Promise.allSettled) — one
 *  dead upstream must not block the other five, and feed_meta is updated with
 *  an "error" status (not silently skipped) so staleness is visible at /health,
 *  never silently masked as still-fresh (SPEC's fail-loud pattern, §10). */
export async function refreshAllFeeds(
  db: WritableD1,
  kv: WritableKV,
  now: number,
  fetchText: FetchFn = defaultFetchFeedText,
  secrets: FeedSecrets = {},
  retryDelayMs: number = RETRY_DELAY_MS,
): Promise<RefreshOutcome[]> {
  // Retries the download only, and only a transient failure: a missing secret,
  // an unparseable 200 or a 4xx won't change on a second try.
  const fetchWithRetry = async (url: string, timeoutMs?: number): Promise<string> => {
    try {
      return await fetchText(url, timeoutMs);
    } catch (e) {
      if (!isTransient(e)) throw e;
      await new Promise((r) => setTimeout(r, retryDelayMs));
      return fetchText(url, timeoutMs);
    }
  };

  const results = await Promise.allSettled(
    FEED_SOURCES.map(async (src): Promise<RefreshOutcome> => {
      let url = src.url;
      if (src.secret) {
        const key = secrets[src.secret];
        if (!key) throw new Error(`${src.secret} secret not set (wrangler secret put ${src.secret})`);
        url = url.replace("{secret}", encodeURIComponent(key));
      }
      const text = await fetchWithRetry(url, src.timeoutMs);
      const lines = src.format === "urlhaus-csv-online" ? parseUrlhausOnline(text) : parseLines(text);
      if (src.format === undefined) await refuseShrunkList(db, src, lines.length);
      return src.kind === "d1" ? refreshD1Feed(db, src, lines, now) : refreshKvFeed(db, kv, src, lines, now);
    }),
  );

  return Promise.all(
    results.map(async (r, i) => {
      if (r.status === "fulfilled") return r.value;
      const src = FEED_SOURCES[i];
      let message = r.reason instanceof Error ? r.reason.message : String(r.reason);
      // Scrub every configured secret (raw and URL-encoded): this text is stored in
      // feed_meta and served publicly at /health.
      for (const key of Object.values(secrets)) {
        if (!key) continue;
        message = message.split(key).join("[redacted]").split(encodeURIComponent(key)).join("[redacted]");
      }
      // refreshAllFeeds never throws, so without this a failed feed leaves no
      // trace in Workers Logs; feed_meta alone is only seen if someone reads /health.
      console.error(`feed refresh failed: ${src.name}: ${message}`);
      // Record the failure in feed_meta too — a source that's been failing for
      // days should be visible at /health, not indistinguishable from "fresh".
      try {
        await db
          // entry_count and last_ok carry over: the old blob is still what's served.
          .prepare("INSERT OR REPLACE INTO feed_meta (source, last_refresh, last_status, entry_count, last_ok) VALUES (?, ?, ?, COALESCE((SELECT entry_count FROM feed_meta WHERE source = ?), 0), (SELECT last_ok FROM feed_meta WHERE source = ?))")
          .bind(src.name, now, `error: ${message}`, src.name, src.name)
          .run();
      } catch {
        /* feed_meta write itself failed — the allSettled result below still surfaces the original error */
      }
      return { source: src.name, status: "error" as const, entryCount: 0, error: message };
    }),
  );
}

export interface FeedMetaRow {
  source: string;
  last_refresh?: number;
  last_status: string;
  entry_count?: number;
  last_ok?: number | null;
}

/** One line per declared feed whose last successful refresh is missing or older
 *  than STALE_AFTER_MS. Goes into a check's degraded[] (so never SAFE) and /health. */
export function staleFeeds(rows: FeedMetaRow[], now: number): string[] {
  const out: string[] = [];
  for (const { name } of FEED_SOURCES) {
    const lastOk = rows.find((r) => r.source === name)?.last_ok;
    if (lastOk == null) out.push(`${name} feed stale (no successful refresh on record)`);
    else if (now - lastOk > STALE_AFTER_MS) out.push(`${name} feed stale (last good refresh ${Math.floor((now - lastOk) / 3_600_000)}h ago)`);
  }
  return out;
}
