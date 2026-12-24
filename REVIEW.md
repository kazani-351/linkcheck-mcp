# What a review of this repo looks for

In this repo, failure looks like **a wrong SAFE**. Look for that first.

**Read before reviewing:** [CLAUDE.md](CLAUDE.md), [docs/SECURITY.md](docs/SECURITY.md), and the part of [SPEC.md](SPEC.md) the change touches.

## Important (must be fixed or answered)

1. A path where a check fails, is skipped, is cut short or finds no data, and the result can still be `SAFE` or `NO_FLAGS`. Trace it to `computeVerdict`, `runCheckSkill` or the worst-verdict step in `check_text`.
2. A checked link's body being read, or a request to a host the caller controls without the private-host check.
3. A secret reaching a response, a log, an error message or `/health`.
4. Owner-only work reachable without the owner token.
5. A scan rule that can run slower than linear on crafted input.
6. A D1 query that can bind more than 100 values.
7. A bug fix with no test that fails without the fix.
8. A claim in the README, landing page, server card or `docs/` that the change makes untrue.

## Nit (at most 3)

Naming, small duplication, unclear comments. Skip formatting.

## Skip

`package-lock.json`, `src/brand-assets.ts`, `brand/`. Do review updates to the rules in `src/data/`: they run inside the Worker.

## How to report

- Start with the counts: "2 important, 1 nit". If there is nothing, say "Nothing to fix".
- Every finding needs a file and line, plus the input that triggers it. No guesses from a name.
- Mark a bug the change did not cause as "pre-existing".
- Name the kind of bug, so every case gets fixed at once.
- After round one, review only what changed. After three rounds, stop and question the approach.
- Never put an exploitable weakness in a public issue or pull request comment.
