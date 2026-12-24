// Golden checks against a running linkcheck (SPEC section 12). Read-only.
// Usage: node .claude/skills/verify/golden.mjs [base-url]
const base = (process.argv[2] ?? "https://linkcheck-mcp.kazani.workers.dev").replace(/\/$/, "");
const HOUR = 3_600_000;
let failed = 0;

async function step(name, fn) {
  try {
    const problem = await fn();
    if (problem) failed++;
    console.log(`${problem ? "FAIL" : "PASS"}  ${name}${problem ? `: ${problem}` : ""}`);
  } catch (e) {
    failed++;
    console.log(`FAIL  ${name}: ${e.message}`);
  }
}

const request = (path, init = {}) => fetch(base + path, { ...init, signal: AbortSignal.timeout(30_000) });

async function check(url) {
  const res = await request("/check", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url }),
  });
  const body = await res.json();
  if (!res.ok) throw new Error(`HTTP ${res.status} ${JSON.stringify(body)}`);
  return body;
}

async function mcp(method, params = {}) {
  const res = await request("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await res.text();
  const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5)).join("") || text;
  const msg = JSON.parse(data);
  if (!msg.result) throw new Error(`HTTP ${res.status} ${data.slice(0, 200)}`);
  return msg.result;
}

/** Flagged, and by this rule: another signal must not hide a broken one. */
const flaggedBy = (url, rule) => async () => {
  const r = await check(url);
  const ids = r.heuristics.map((h) => h.id);
  return r.verdict !== "SAFE" && ids.includes(rule) ? "" : `got ${r.verdict}, rules hit: ${ids.join() || "none"}, want ${rule}`;
};

await Promise.all([
  step("threat lists are fresh and not empty", async () => {
    const { feeds } = await (await request("/health")).json();
    if (!Array.isArray(feeds) || feeds.length !== 6) return `expected 6 lists, got ${JSON.stringify(feeds).slice(0, 120)}`;
    return feeds
      .filter((f) => f.last_status !== "ok" || !f.entry_count || Date.now() - f.last_refresh > 48 * HOUR)
      .map((f) => `${f.source} ${f.last_status}, ${f.entry_count} entries`)
      .join("; ");
  }),
  step("clean site is SAFE", async () => {
    const r = await check("https://anthropic.com");
    return r.verdict === "SAFE" ? "" : `got ${r.verdict} (${r.verdictReason})`;
  }),
  step("lookalike letters are flagged", flaggedBy("https://\u0430pple.com", "homograph_mixed_script")),
  step("bare IP host is flagged", flaggedBy("http://192.0.2.1/paypal", "ip_literal_host")),
  step("@ trick is flagged", flaggedBy("https://paypal.com@example.com/", "embedded_credentials")),
  step("internal address is refused", async () => {
    const r = await check("http://169.254.169.254/");
    return r.verdict !== "SAFE" && r.hops.length === 0 ? "" : `verdict ${r.verdict}, ${r.hops.length} requests made`;
  }),
  step("trackers are removed", async () => {
    const r = await check("https://example.com/?utm_source=x&fbclid=y&keep=1");
    return r.cleanedUrl === "https://example.com/?keep=1" ? "" : `cleanedUrl is ${r.cleanedUrl}`;
  }),
  step("agents see exactly three tools", async () => {
    const names = (await mcp("tools/list")).tools.map((t) => t.name).sort().join();
    return names === "check_skill,check_text,check_url" ? "" : `got ${names}`;
  }),
  step("check_text finds plain, bare and defanged links", async () => {
    const text = "https://example.com/a then example.org and hxxps://example[.]net/b";
    const r = await mcp("tools/call", { name: "check_text", arguments: { text, compact: true } });
    const hosts = JSON.parse(r.content[0].text).checked.map((c) => new URL(c.url).hostname).sort().join();
    return hosts === "example.com,example.net,example.org" ? "" : `found ${hosts}`;
  }),
]);

console.log(failed ? `\n${failed} failed on ${base}` : `\nAll passed on ${base}`);
process.exitCode = failed ? 1 : 0;
