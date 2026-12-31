// A pretend internet and a real database for the checks in this folder. The Worker
// runs unmodified: only fetch, the clock and the two bindings are replaced.
//   - D1 is SQLite with this repo's own migrations and Cloudflare's 100-value limit.
//   - Lists are loaded by the Worker's own daily refresh, never planted by hand.
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";
import worker from "../src/index.ts";

export const HOUR = 3_600_000;
const MIGRATIONS = new URL("../migrations/", import.meta.url);

/** The six downloads, by a word in their address. Each holds one listed entry plus filler. */
export const LISTS = {
  urlhaus: { match: "urlhaus", listed: "https://files.listed-url.test/x.exe" },
  shorteners: { match: "urlshortener", listed: "short.test" },
  tlds: { match: "spam-tlds", listed: "badtld" },
  domains: { match: "tif.mini", listed: "listed-domain.test" },
  ips: { match: "ips/tif", listed: "203.0.113.66" },
  nrd: { match: "dga7", listed: "random-new.test" },
} as const;
export type ListName = keyof typeof LISTS;

export const LISTED_URL = LISTS.urlhaus.listed;
export const SECRETS = { VIRUSTOTAL_API_KEY: "SENTINEL-vt", TYPESAFE_API_KEY: "SENTINEL-jev", URLHAUS_AUTH_KEY: "SENTINEL-urlhaus" };
export const OWNER = "SENTINEL-owner";

type Reply = { status?: number; body?: string | Uint8Array; location?: string };
export type Site = Reply | ((method: string) => Reply);
export interface Seen {
  url: string;
  method: string;
  sent: string; // address, headers and body in one string, to search for secrets
}

const realNow = Date.now;
const realFetch = globalThis.fetch;
const realLog = { error: console.error, warn: console.warn, log: console.log };
// Each world starts a day after the last one ended, so nothing cached at module level carries over.
let last: { now: number } = { now: realNow() };

export class World {
  now = last.now + 24 * HOUR;
  sites = new Map<string, Site>();
  lists = new Map<ListName, Site>();
  seen: Seen[] = [];
  kvReads: string[] = [];
  kv = new Map<string, string>();
  d1 = { statements: 0, rowsWritten: 0 };
  /** Set to make a database query fail when its SQL contains this text. */
  d1Broken: string | null = null;
  /** What VirusTotal and Jev answer. 404 is VirusTotal's normal "never seen this link". */
  paidStatus = 404;
  logged: string[] = [];
  private db = new DatabaseSync(":memory:");
  env: Record<string, unknown>;

  constructor(extraEnv: Record<string, unknown> = {}) {
    last = this;
    for (const f of readdirSync(MIGRATIONS).sort()) this.db.exec(readFileSync(new URL(f, MIGRATIONS), "utf8"));
    for (const name of Object.keys(LISTS) as ListName[]) this.lists.set(name, { body: listBody(name) });
    this.env = { URLHAUS_AUTH_KEY: SECRETS.URLHAUS_AUTH_KEY, FEEDS_DB: this.d1Binding(), VERDICT_CACHE: this.kvBinding(), ...extraEnv };
    Date.now = () => this.now;
    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => this.answer(input, init)) as typeof fetch;
    for (const level of ["error", "warn", "log"] as const) console[level] = (...args: unknown[]) => void this.logged.push(args.join(" "));
  }

  private d1Binding() {
    const run = (sql: string, values: unknown[]) => {
      this.d1.statements++;
      if (this.d1Broken && sql.includes(this.d1Broken)) throw new Error("D1_ERROR: injected failure");
      if (values.length > 100) throw new Error("D1_ERROR: too many SQL variables"); // Cloudflare's limit, not SQLite's
      return this.db.prepare(sql);
    };
    return {
      prepare: (sql: string) => ({
        bind: (...values: unknown[]) => ({
          all: async () => ({ results: run(sql, values).all(...(values as string[])) }),
          run: async () => {
            const r = run(sql, values).run(...(values as string[]));
            this.d1.rowsWritten += Number(r.changes) * 2; // the row and its index entry
            return { success: true };
          },
        }),
      }),
    };
  }

  private kvBinding() {
    return {
      get: async (key: string, opts?: { type: "stream" }) => {
        this.kvReads.push(key);
        const v = this.kv.get(key) ?? null;
        return opts?.type === "stream" && v !== null ? new Blob([v]).stream() : v;
      },
      put: async (key: string, value: string) => {
        const size = Buffer.byteLength(value);
        if (size > 26_214_400) throw new Error(`KV PUT failed: 413 Value length of ${size} exceeds limit of 26214400.`);
        this.kv.set(key, value);
      },
    };
  }

  private async answer(input: RequestInfo | URL, init: RequestInit = {}): Promise<Response> {
    const url = String(input instanceof Request ? input.url : input);
    const method = init.method ?? "GET";
    const headers = [...new Headers(input instanceof Request ? input.headers : undefined), ...new Headers(init.headers)];
    this.seen.push({ url, method, sent: `${url}\n${JSON.stringify(headers)}\n${String(init.body ?? "")}` });
    // A name with an empty part ("..") exists nowhere: no address, no connection.
    const exists = (host: string) => host.replace(/\.$/, "").split(".").every(Boolean);
    if (url.startsWith("https://cloudflare-dns.com/")) {
      const name = new URL(url).searchParams.get("name") ?? "";
      return Response.json({ Answer: exists(name) ? [{ type: 1, data: "93.184.216.34" }] : [] });
    }
    if (!exists(new URL(url).hostname)) throw new TypeError("fetch failed");
    if (url.includes("virustotal.com") || url.includes("typesafe.ai")) return new Response("{}", { status: this.paidStatus });
    if (url.includes("githubusercontent.com/hagezi/")) return new Response("404: Not Found", { status: 404 }); // gone since 2026-12-31
    const list = /abuse\.ch|hagezi/.test(url) && (Object.keys(LISTS) as ListName[]).find((n) => url.includes(LISTS[n].match));
    const site = list ? this.lists.get(list) : this.sites.get(url);
    const r: Reply = typeof site === "function" ? site(method) : (site ?? {});
    // A caller that didn't ask for redirect:"manual" is carried along, as real fetch would.
    if (r.location && (init.redirect ?? "follow") === "follow") return this.answer(new URL(r.location, url), init);
    const status = r.status ?? (r.location ? 302 : 200);
    return new Response(method === "HEAD" ? null : ((r.body ?? "") as BodyInit), { status, headers: r.location ? { location: r.location } : {} });
  }

  /** A GitHub repo o/r on branch main. Returns the address its files download from. */
  repo(files: Record<string, string | Uint8Array>): string {
    const commit = "a".repeat(40);
    const api = "https://api.github.com/repos/o/r";
    const raw = `https://raw.githubusercontent.com/o/r/${commit}/`;
    this.sites.set(api, { body: '{"default_branch":"main"}' });
    for (const ref of ["HEAD", "main"]) this.sites.set(`${api}/commits/${ref}`, { body: commit });
    const tree = Object.entries(files).map(([path, body]) => ({ path, type: "blob", size: body.length }));
    this.sites.set(`${api}/git/trees/${commit}?recursive=1`, { body: JSON.stringify({ tree }) });
    for (const [path, body] of Object.entries(files)) this.sites.set(raw + encodeURI(path), { body });
    return raw;
  }

  /** The daily cron job, start to finish. */
  async refresh(): Promise<void> {
    const pending: Promise<unknown>[] = [];
    await worker.scheduled({} as ScheduledEvent, this.env as never, { waitUntil: (p: Promise<unknown>) => void pending.push(p) } as never);
    await Promise.all(pending);
  }

  request(path: string, init: RequestInit = {}): Promise<Response> {
    const headers = { host: "localhost", "content-type": "application/json", accept: "application/json, text/event-stream", ...(init.headers as object) };
    return worker.fetch(new Request(`http://localhost${path}`, { ...init, headers }), this.env as never, { waitUntil() {}, passThroughOnException() {} } as never);
  }

  /** POST /check. An HTTP error comes back as verdict "ERROR", which is loud and so never a wrong SAFE. */
  async check(url: string): Promise<{ verdict: string; [k: string]: unknown }> {
    const res = await this.request("/check", { method: "POST", body: JSON.stringify({ url }) });
    const body = (await res.json()) as { verdict?: string; error?: string };
    return { ...body, verdict: body.verdict ?? "ERROR" };
  }

  async rpc(method: string, params: object = {}): Promise<{ result: any; bytes: number }> {
    const res = await this.request("/mcp", { method: "POST", body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });
    const text = await res.text();
    return { result: JSON.parse(text.split("data: ")[1] ?? text).result, bytes: text.length };
  }

  /** One MCP tool call; `out` is its parsed answer, or null when the tool reported an error. */
  async tool(name: string, args: object): Promise<{ out: any; bytes: number }> {
    const { result, bytes } = await this.rpc("tools/call", { name, arguments: args });
    return { out: result.isError ? null : JSON.parse(result.content[0].text), bytes };
  }
}

/** A list body in the shape its source uses, with `size` entries. */
export function listBody(name: ListName, size = 20): string {
  const { listed } = LISTS[name];
  const filler = Array.from({ length: size - 1 }, (_, i) => {
    if (name === "urlhaus") return `https://filler-${i}.test/f.bin`;
    if (name === "ips") return `198.51.${i >> 8}.${i & 255}`;
    return name === "tlds" ? `filler${i}` : `filler-${i}.test`;
  });
  const all = [...filler, listed];
  if (name !== "urlhaus") return ["# title", ...all].join("\n");
  const row = (u: string, i: number) => `"${i}","2026-01-01 00:00:00","${u}","online","","malware_download","","https://urlhaus.abuse.ch/","t"`;
  return ["# abuse.ch URLhaus Database Dump (CSV - recent URLs only)", ...all.map(row)].join("\r\n");
}

/** A world whose lists loaded fine a moment ago. */
export async function healthyWorld(extraEnv?: Record<string, unknown>): Promise<World> {
  const w = new World(extraEnv);
  await w.refresh();
  return w;
}

export function restoreGlobals(): void {
  Date.now = realNow;
  globalThis.fetch = realFetch;
  Object.assign(console, realLog);
}

/** `text` as invisible Unicode tag characters. */
export const inTagCharacters = (text: string) => [...text].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join("");
