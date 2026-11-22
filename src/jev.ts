// TypeSafe Jev client — optional, owner-supplied key, degrades cleanly like
// virustotal.ts. Asks ONE typed yes/no ("noul") question: does this hostname
// impersonate a brand it doesn't belong to? That's a gap the structural
// heuristics can't see (paypal-secure-verify.com is plain ASCII, shallow, https).
//
// Request/response shape checked against the official docs.typesafe.ai/api.md
// (2026-09-27): POST /v1/systemone, Bearer auth, answers.<id>.noul = P(yes),
// errors 401/422/429/529. NOT yet verified with a live call — do that before
// trusting it in prod (VirusTotal gotcha in CLAUDE.md: docs aren't proof).
//
// Model signal, not a feed: it can only ever push toward SUSPICIOUS (scorer.ts),
// never DANGEROUS, and a failed call is degraded (AC1) — never SAFE evidence.

const JEV_URL = "https://api.typesafe.ai/v1/systemone";
const JEV_TIMEOUT_MS = 3000;
const QUESTION_ID = "brand_impersonation";

export interface JevResult {
  checked: boolean; // false if Jev wasn't consulted (no key, or a real failure)
  impersonation: number; // P(yes) in [0,1]; 0 when not checked
  degraded?: string;
}

export async function checkJev(
  hostname: string,
  apiKey: string | undefined,
  fetchImpl: typeof fetch = fetch,
): Promise<JevResult> {
  if (!apiKey) {
    return { checked: false, impersonation: 0 };
  }

  try {
    const res = await fetchImpl(JEV_URL, {
      method: "POST",
      headers: { authorization: `Bearer ${apiKey}`, "content-type": "application/json" },
      body: JSON.stringify({
        model: "jev-latest",
        // Hostname ONLY: full URLs can carry tokens/emails in the query, and
        // TypeSafe's MCA §4.1/4.3 keeps a perpetual right to derive Telemetry
        // from Input. The question only needs the host anyway.
        state: { hostname },
        questions: {
          [QUESTION_ID]: {
            type: "noul",
            instructions:
              "Does `hostname` imitate a well-known brand, company, bank, or service that it is not the official domain of?",
            criteria: {
              true: "A brand name is combined with words like login, secure, verify, account, support, or placed on an unrelated domain (e.g. paypal-verify.com, apple.id-support.net)",
              false: "It is the brand's own official domain, or no brand is referenced",
            },
          },
        },
      }),
      signal: AbortSignal.timeout(JEV_TIMEOUT_MS),
    });

    if (res.status === 429 || res.status === 529) {
      return { checked: false, impersonation: 0, degraded: `Jev unavailable (HTTP ${res.status})` };
    }
    if (!res.ok) {
      return { checked: false, impersonation: 0, degraded: `Jev returned HTTP ${res.status}` };
    }

    const body = (await res.json()) as { answers?: Record<string, { noul?: unknown }> };
    const p = body.answers?.[QUESTION_ID]?.noul;
    if (typeof p !== "number" || p < 0 || p > 1) {
      // Fail loud on an unexpected shape — never read a missing answer as "no".
      return { checked: false, impersonation: 0, degraded: "Jev response missing a valid noul answer" };
    }
    return { checked: true, impersonation: p };
  } catch (e) {
    return { checked: false, impersonation: 0, degraded: `Jev lookup failed: ${(e as Error).message}` };
  }
}
