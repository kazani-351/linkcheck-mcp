import { test } from "node:test";
import assert from "node:assert/strict";
import { checkJev } from "./jev.ts";

// Offline tests stub fetch; the live test is gated on a key like virustotal.test.ts.
const KEY = process.env.JEV_TEST_KEY;

function stub(status: number, body: unknown): typeof fetch {
  return (async () => new Response(JSON.stringify(body), { status })) as typeof fetch;
}

test("checkJev: no key -> checked:false, no network call", async () => {
  let called = false;
  const r = await checkJev("example.com", undefined, (async () => {
    called = true;
    return new Response("{}");
  }) as typeof fetch);
  assert.equal(r.checked, false);
  assert.equal(r.degraded, undefined);
  assert.equal(called, false);
});

test("checkJev: parses answers.brand_impersonation.noul", async () => {
  const r = await checkJev("x", "k", stub(200, { answers: { brand_impersonation: { type: "noul", noul: 0.97 } } }));
  assert.deepEqual(r, { checked: true, impersonation: 0.97 });
});

test("checkJev: missing/invalid answer is degraded, never read as 'no'", async () => {
  for (const body of [{}, { answers: {} }, { answers: { brand_impersonation: { noul: "0.9" } } }, { answers: { brand_impersonation: { noul: 1.5 } } }]) {
    const r = await checkJev("x", "k", stub(200, body));
    assert.equal(r.checked, false);
    assert.match(r.degraded ?? "", /missing a valid noul/);
  }
});

test("checkJev: 429/529/401 and network errors are degraded", async () => {
  for (const status of [429, 529, 401]) {
    const r = await checkJev("x", "k", stub(status, {}));
    assert.equal(r.checked, false);
    assert.match(r.degraded ?? "", new RegExp(String(status)));
  }
  const r = await checkJev("x", "k", (async () => {
    throw new Error("boom");
  }) as typeof fetch);
  assert.match(r.degraded ?? "", /Jev lookup failed: boom/);
});

test("checkJev: live — obvious impersonation scores high, real domain low", { skip: !KEY }, async () => {
  const bad = await checkJev("paypal-secure-verify.com", KEY);
  const good = await checkJev("www.paypal.com", KEY);
  assert.equal(bad.checked, true, bad.degraded);
  assert.ok(bad.impersonation > 0.9, `expected >0.9, got ${bad.impersonation}`);
  assert.ok(good.impersonation < 0.5, `expected <0.5, got ${good.impersonation}`);
});
