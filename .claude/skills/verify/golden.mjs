// Golden checks against a running linkcheck (most of SPEC section 12). Read-only.
// Not covered: that a listed bad URL comes back DANGEROUS. No safe, permanent test entry exists.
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

function parse(res, text) {
  try {
    if (res.ok) return JSON.parse(text);
  } catch {
    /* not JSON: report it below with its status */
  }
  throw new Error(`HTTP ${res.status} ${text.slice(0, 200)}`);
}

async function check(url) {
  const res = await request("/check", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ url }),
  });
  return parse(res, await res.text());
}

async function mcp(method, params = {}) {
  const res = await request("/mcp", {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
  });
  const text = await res.text();
  const data = text.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5)).join("") || text;
  const msg = parse(res, data);
  if (!msg.result) throw new Error(`HTTP ${res.status} ${data.slice(0, 200)}`);
  return msg.result;
}

/** The verdict must come from this rule: another signal must not hide a broken one. */
const flaggedBy = (url, want, reason) => async () => {
  const r = await check(url);
  return r.verdict === want && r.verdictReason.includes(reason) ? "" : `got ${r.verdict} (${r.verdictReason}), want ${want} because "${reason}"`;
};

await Promise.all([
  step("threat lists are fresh and not empty", async () => {
    const { status, feeds, stale, blobs } = await (await request("/health")).json();
    if (status !== "ok") return `health is ${status}: ${JSON.stringify({ stale, blobs }).slice(0, 200)}`;
    if (!Array.isArray(feeds) || feeds.length !== 6) return `expected 6 lists, got ${JSON.stringify(feeds).slice(0, 120)}`;
    return feeds
      .filter((f) => f.last_status !== "ok" || !f.entry_count || Date.now() - f.last_refresh > 50 * HOUR)
      .map((f) => `${f.source} ${f.last_status}, ${f.entry_count} entries, ${Math.round((Date.now() - f.last_refresh) / HOUR)} h old`)
      .join("; ");
  }),
  step("clean site is SAFE", async () => {
    const r = await check("https://anthropic.com");
    return r.verdict === "SAFE" ? "" : `got ${r.verdict} (${r.verdictReason})`;
  }),
  step("lookalike letters are flagged", flaggedBy("https://\u0430pple.com", "SUSPICIOUS", "mixes character scripts")),
  step("bare IP host is flagged", flaggedBy("http://192.0.2.1/paypal", "SUSPICIOUS", "bare IP address")),
  step("@ trick is flagged", flaggedBy("https://paypal.com@example.com/", "DANGEROUS", "embedded credentials")),
  step("internal address is refused", async () => {
    const r = await check("http://169.254.169.254/");
    return r.verdict !== "SAFE" && r.stoppedReason === "private_host" ? "" : `verdict ${r.verdict}, stopped because: ${r.stoppedReason}`;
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
    const { checked } = JSON.parse(r.content[0].text);
    const unchecked = checked.filter((c) => !c.verdict);
    if (unchecked.length) return `no verdict for ${unchecked.map((c) => c.url).join()}`;
    const hosts = checked.map((c) => new URL(c.url).hostname).sort().join();
    return hosts === "example.com,example.net,example.org" ? "" : `found ${hosts}`;
  }),
]);

console.log(failed ? `\n${failed} failed on ${base}` : `\nAll passed on ${base}`);
process.exitCode = failed ? 1 : 0;
