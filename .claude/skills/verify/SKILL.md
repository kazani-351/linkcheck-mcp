---
name: verify
description: Prove a linkcheck-mcp change works, before it ships and after it is live. Use before saying a change to this repo is done, and after every deploy.
---

# Verify linkcheck-mcp

Run from the repo root. `wrangler dev` can't run on macOS older than 13.5, so the proof is tests first, then the live server.

## Before it ships

1. Run `npm test` and `npm run typecheck`. Pass: 0 failures and no type errors. Five skipped tests are normal, because they need live keys. Two tests need the network.
2. For a bug fix, run the new test against the old code too. It must fail there. If it passes, it doesn't test the bug.
3. For a change to a verdict, give one input that should now change and one that should stay the same, and show both results.

## After a deploy

1. Wait about 30 seconds, because the old version can still answer right after a deploy. Then run `node .claude/skills/verify/golden.mjs`. It makes about ten read-only requests. Pass: every line says PASS and the exit code is 0. For another server without a login, add its base URL.
2. Call the changed behaviour on the live server and show the response. This also proves the new version is the one answering.
3. If a line fails, run it again up to 3 times, 20 seconds apart. If it still fails, say so and offer a rollback. Don't deploy a second fix on top without asking.

## Report

Say what ran, with its output. List what didn't run and why. The script can't prove that a listed bad link comes back DANGEROUS, so say that when a change touches the threat lists. "Tests pass" is not "it works live".

If this misses a real bug, add the case to `golden.mjs` or to the tests in the same change.
