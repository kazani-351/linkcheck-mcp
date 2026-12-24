// Deterministic unit tests for the resolver's pure logic (no network).
// Run: `node --test src/resolver.test.ts`
import { test } from "node:test";
import assert from "node:assert/strict";
import { resolveUrl, assertHttpUrl, isPrivateHost, hasCrossDomainHop, bareHost } from "./resolver.ts";
import { computeVerdict } from "./scorer.ts";

test("assertHttpUrl accepts http and https", () => {
  assert.equal(assertHttpUrl("https://example.com").protocol, "https:");
  assert.equal(assertHttpUrl("http://example.com").protocol, "http:");
});

test("assertHttpUrl rejects non-http schemes and junk", () => {
  for (const bad of ["ftp://x.com", "javascript:alert(1)", "data:text/html,x", "mailto:a@b.c", "not a url"]) {
    assert.throws(() => assertHttpUrl(bad), `should reject ${bad}`);
  }
});

test("isPrivateHost flags loopback, private, link-local, metadata", () => {
  for (const h of ["localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.0.1", "172.31.255.255", "169.254.169.254", "0.0.0.0", "::1", "[::1]", "fd00::1", "[fc00::1]"]) {
    assert.equal(isPrivateHost(h), true, `${h} should be private`);
  }
});

test("isPrivateHost allows public hosts", () => {
  for (const h of ["8.8.8.8", "1.1.1.1", "github.com", "example.com", "172.32.0.1", "172.15.0.1", "fdic.gov", "fcbarcelona.com", "fd-login-verify.com"]) {
    assert.equal(isPrivateHost(h), false, `${h} should be public`);
  }
});

test("hasCrossDomainHop: true when the chain jumps domains mid-flight", () => {
  assert.equal(hasCrossDomainHop(["https://bit.ly/x", "https://evil.ru/phish"]), true);
});

test("hasCrossDomainHop: false for same-domain redirects (e.g. http->https on one site)", () => {
  assert.equal(hasCrossDomainHop(["http://example.com/", "https://example.com/"]), false);
});

test("hasCrossDomainHop: false for apex<->www (real prod false-positive, SPEC §20 bug #16)", () => {
  assert.equal(hasCrossDomainHop(["https://anthropic.com/", "https://www.anthropic.com/"]), false);
});

test("hasCrossDomainHop: false for same-registrable-domain subdomain moves (login.x.com -> account.x.com)", () => {
  assert.equal(hasCrossDomainHop(["https://login.example.com/", "https://account.example.com/"]), false);
});

test("hasCrossDomainHop: single-URL chain (no redirect) is never a cross-domain hop", () => {
  assert.equal(hasCrossDomainHop(["https://example.com/"]), false);
});

test("isPrivateHost: IPv4-mapped, link-local and unspecified IPv6, and CGNAT are private; public stays public", () => {
  for (const u of ["http://[::ffff:127.0.0.1]/", "http://[::ffff:169.254.169.254]/", "http://[fe80::1]/", "http://[::]/", "http://100.64.0.1/"]) {
    assert.equal(isPrivateHost(new URL(u).hostname), true, u);
  }
  for (const u of ["http://[2606:4700::1]/", "http://[::ffff:8.8.8.8]/", "http://fdic.gov/", "http://100.128.0.1/"]) {
    assert.equal(isPrivateHost(new URL(u).hostname), false, u);
  }
});

// Never false-SAFE (SPEC §9): stopping before the real destination must be visible
// in degraded[], and the last known target must count for the cross-domain check.
async function resolveWith(route: (url: string) => string | null, start: string) {
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL) => {
    const location = route(String(input));
    return new Response(null, location ? { status: 302, headers: { location } } : { status: 200 });
  }) as typeof fetch;
  try {
    return await resolveUrl(start);
  } finally {
    globalThis.fetch = realFetch;
  }
}
/** hop.example/1 → /2 → … → /n → end */
const hopChain = (n: number, end: string) => (url: string) => {
  const i = Number(url.match(/^https:\/\/hop\.example\/(\d+)$/)?.[1]);
  if (!i) return null;
  return i < n ? `https://hop.example/${i + 1}` : end;
};
const verdictOf = (r: Awaited<ReturnType<typeof resolveUrl>>) =>
  computeVerdict({ heuristics: [], feedSignals: [], isShortener: false, stoppedReason: r.stoppedReason, degraded: r.degraded, crossDomainHops: r.crossDomainHops }).verdict;

test("a trailing dot on the host changes neither the private-host check nor the domain-jump check", () => {
  assert.equal(isPrivateHost("localhost."), true);
  assert.equal(isPrivateHost("example.com."), false);
  assert.equal(hasCrossDomainHop(["https://good.com./", "https://evil.com./"]), true);
  assert.equal(hasCrossDomainHop(["https://good.com./", "https://www.good.com/"]), false);
});

test("bareHost drops trailing dots only, never returns an empty name, and stays fast on a long run of dots", () => {
  assert.equal(bareHost("evil.com."), "evil.com");
  assert.equal(bareHost("evil.com.."), "evil.com");
  assert.equal(bareHost("a..b"), "a..b");
  assert.equal(bareHost("."), ".");
  assert.equal(bareHost(""), "");
  const start = performance.now();
  bareHost(".".repeat(1_000_000) + "a");
  bareHost("a" + ".".repeat(1_000_000));
  assert.ok(performance.now() - start < 500, "must be linear");
});

test("a chain longer than the hop cap is degraded, never SAFE", async () => {
  const r = await resolveWith(hopChain(40, "https://landing.test/"), "https://hop.example/1");
  assert.equal(r.stoppedReason, "max_hops");
  assert.ok(r.degraded.some((d) => d.includes("hop cap reached")), JSON.stringify(r.degraded));
  assert.equal(verdictOf(r), "SUSPICIOUS");
});

test("a domain jump on the very last allowed hop is still seen", async () => {
  const r = await resolveWith(hopChain(10, "https://landing.test/"), "https://hop.example/1");
  assert.equal(r.finalUrl, "https://landing.test/");
  assert.equal(r.crossDomainHops, true);
  assert.equal(verdictOf(r), "SUSPICIOUS");
});

test("a redirect loop is degraded, never SAFE", async () => {
  const r = await resolveWith((u) => (u.endsWith("/a") ? "https://hop.example/b" : "https://hop.example/a"), "https://hop.example/a");
  assert.equal(r.stoppedReason, "loop");
  assert.ok(r.degraded.some((d) => d.includes("redirect loop")), JSON.stringify(r.degraded));
  assert.equal(verdictOf(r), "SUSPICIOUS");
});

test("a chain that ends inside the hop cap stays clean", async () => {
  const r = await resolveWith(hopChain(9, "https://hop.example/done"), "https://hop.example/1");
  assert.equal(r.stoppedReason, "ok");
  assert.deepEqual(r.degraded, []);
  assert.equal(verdictOf(r), "SAFE");
});
