# Threat model

What linkcheck defends, from whom, and what it does not cover. To report a problem, follow [SECURITY.md](../SECURITY.md). Suspected open weaknesses go through private reporting and are not listed here.

Last checked against the code: 2026-12-24, commit `3ecee1e`. **(checked)** means our code enforces it, in the place named. A claim without that tag rests on Cloudflare or on the design.

## Summary

A Cloudflare Worker takes a link, some text or an agent skill from an anonymous caller. It requests the link's headers, looks the host up in threat lists, and returns a verdict. Threat lists refresh once a day into D1 and KV storage. The public server has no login.

## What we protect

- **The verdict.** People and agents act on it. This is the main asset.
- **The caller's agent.** Our output goes into a model's context.
- **Secrets.** `OWNER_TOKEN`, `VIRUSTOTAL_API_KEY`, `TYPESAFE_API_KEY`, `URLHAUS_AUTH_KEY` and the optional `MCP_BEARER_TOKEN`. All are Worker secrets, never in the repo.
- **The threat lists** in D1 and KV.
- **The free-plan quota** that keeps the public server running.
- **The privacy of checked links.**
- **The Cloudflare account** that can deploy the Worker.

## Who we don't trust

| Party | What they control |
|---|---|
| Anonymous caller | Tool input, how often they call |
| Owner of a checked link | Redirects, status codes, headers, DNS, and the text of every redirect address we report back |
| Author of a checked email or skill | All of its text, including hidden text |
| Threat list publishers | List contents. We trust them to be honest, not to be always up |
| VirusTotal and TypeSafe | Answers that can make an owner's verdict stricter |
| npm packages and the bundled ClearURLs rules | Code and rules that run inside the Worker. Package versions are pinned in `package-lock.json`; the rules are a copy we update by hand |

## Goals

- **G1.** Never return `SAFE` when a check could not run. This is a goal, not a guarantee. We know of cases that fall short, and fixing them comes before new features.
- **G2.** Never read or run the body of a checked link. (checked: `probe` in `src/resolver.ts`) `check_skill` does read skill files, from GitHub only, and never runs them.
- **G3.** Only the owner's checks use the VirusTotal and TypeSafe keys, and only the owner can force a list refresh. (checked: `fetch` in `src/index.ts`)
- **G4.** No secret appears in a response, an error or `/health`. (checked: `refreshAllFeeds` in `src/refresh.ts` removes keys from stored errors)
- **G5.** Text quoted from checked content is limited and labelled as data. This is a goal. Today the number of findings is limited, and `check_text` and `check_skill` tell the agent to treat excerpts as data.

G1 is the rule every change is reviewed against. A case that breaks it is a security bug, so please report it privately.

## Threats and controls

| ID | Threat | Control |
|---|---|---|
| T1 | A link hides its destination behind redirects | Each hop is followed by hand and recorded; most jumps between sites are flagged |
| T2 | A link makes the server request an internal address | Common private, loopback and link-local addresses written in the link are refused at every hop (checked: `src/resolver.ts`). Names that point to such addresses are not refused. We rely on the Worker running on Cloudflare's network, not beside a private one |
| T3 | A slow or endless server ties up a link check | A time limit on every hop and a limit on hops (checked: `src/resolver.ts`). There is no overall time limit |
| T4 | A checked email, skill or redirect address gives orders to the caller's agent | Hidden text is surfaced, the number of findings is limited, and `check_text` and `check_skill` say to treat excerpts as data. The calling agent must treat every address and excerpt as data |
| T5 | The GitHub fetch is steered to another host | Only GitHub's own hosts are contacted, redirects are refused, and the scan is pinned to a commit (checked: `src/github.ts`) |
| T6 | Huge input burns CPU | Size limits on the `check_url` link, on text and on skill files (checked: `src/index.ts`, `src/github.ts`), then Cloudflare's own CPU limit |
| T7 | Someone guesses the owner token | Constant-time comparison; with no token set, nobody is the owner (checked: `src/index.ts`) |
| T8 | A bad download wipes a threat list | A download that is empty, doesn't look like a list, or (for the HaGeZi lists) lost more than half its entries is rejected, and the old list stays (checked: `src/refresh.ts`) |
| T9 | Someone uses the server to send requests to other sites | Headers only, a limit on links per call and on hops, and a user agent that names this project so a site owner can find us |

## Known limits we accept

| ID | Limit | How it shows |
|---|---|---|
| R1 | JavaScript and `<meta refresh>` redirects are not seen, because the page is never loaded | Stated in the README |
| R2 | A server can show us one thing and a person another | Nothing on our side detects it. The verdict is one input, not proof |
| R3 | A brand new bad domain may be on no list yet | Structural checks may catch it |
| R4 | Checking a link requests it, so a one-click unsubscribe or sign-in link may fire | Stated in the README |
| R5 | No per-caller limit in our code; heavy use can exhaust the free quota | Requests start failing. We rely on the free plan stopping requests instead of billing |
| R6 | A skill scan misses new or disguised payloads | The result says so, and its best verdict is `NO_FLAGS` |
| R7 | The final host name goes to Cloudflare DNS. Owner checks also send the final address, with its query string, to VirusTotal and the final host name to TypeSafe. A skill scan from a GitHub link sends the repo and file names to GitHub | Stated here; the README covers the DNS and VirusTotal parts |
| R8 | Cloudflare's request logs are on for the Worker | Our code writes no checked links to them |

## Not a vulnerability

- A `SUSPICIOUS` verdict on a harmless link. That is a quality bug, so open a normal issue.
- Reading `/health`, the server card or `llms.txt`. They are public on purpose.
- An owner using the owner token.

## Duties

- **Maintainer:** keep secrets in Worker secrets, check that every list in `/health` says `ok`, and re-read this file when a new outside service, tool or route is added.
- **Self-hoster:** set `MCP_BEARER_TOKEN` for a private server and use your own keys.
- **Calling agent:** don't treat `SAFE` as permission to enter a password or run code.
